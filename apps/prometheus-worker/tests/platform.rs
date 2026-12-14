use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{ensure, Result};
use axum::{extract::RawQuery, routing::get, Router};
use serde_json::Value;
use tokio::net::TcpListener;

const TOKEN: &str = "synthetic-token-never-logged";

fn worker() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_prometheus-worker"));
    for name in [
        "HACKERONE_API_USERNAME",
        "HACKERONE_API_TOKEN",
        "BUGCROWD_API_TOKEN",
        "INTIGRITI_API_TOKEN",
    ] {
        command.env_remove(name);
    }
    command
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/platforms")
        .join(name)
}

fn json(output: &Output) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn import(platform: &str, file: &str, out: &Path) -> Result<Output> {
    Ok(worker()
        .args([
            "import-platform-scope",
            "--platform",
            platform,
            "--program",
            "acme",
        ])
        .args(["--snapshot-id", "acme-1", "--fixture"])
        .arg(fixture(file))
        .arg("--out")
        .arg(out)
        .output()?)
}

#[test]
fn each_platform_fixture_imports_publishes_and_blocks_its_exclusion() -> Result<()> {
    for (platform, file, excluded) in [
        (
            "hackerone",
            "hackerone-structured-scopes.json",
            "payments.acme.test",
        ),
        (
            "bugcrowd",
            "bugcrowd-engagement-scope.json",
            "status.acme.test",
        ),
        ("intigriti", "intigriti-domains.json", "admin.acme.test"),
    ] {
        let dir = tempfile::tempdir()?;
        let document = dir.path().join("scope.json");
        let report = json(&import(platform, file, &document)?)?;
        assert_eq!(report["published"], false);
        assert_eq!(report["origin"], "fixture");
        assert_eq!(report["program_id"], format!("{platform}-acme"));

        // Importing never overwrites a document under review.
        assert!(!import(platform, file, &document)?.status.success());

        let published = json(
            &worker()
                .args(["publish-scope", "--scope"])
                .arg(&document)
                .arg("--db")
                .arg(dir.path().join("db.sqlite"))
                .output()?,
        )?;
        assert_eq!(published["published"], true);
        assert_eq!(published["scope_blake3"], report["scope_blake3"]);

        let targets = dir.path().join("targets.txt");
        std::fs::write(&targets, format!("www.acme.test\n{excluded}\n"))?;
        let shadow = worker()
            .args(["shadow-mode", "--scope"])
            .arg(&document)
            .arg("--targets")
            .arg(&targets)
            .args(["--action", "http"])
            .output()?;
        let text = String::from_utf8(shadow.stdout)?;
        let decisions: Vec<Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|row| row.get("line").is_some())
            .collect();
        assert_eq!(decisions[0]["decision"], "ALLOW", "{platform}");
        assert_eq!(decisions[1]["decision"], "DENY", "{platform}");
    }
    Ok(())
}

#[test]
fn missing_credentials_keep_the_manual_flow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let output = worker()
        .args([
            "import-platform-scope",
            "--platform",
            "intigriti",
            "--program",
            "acme",
        ])
        .arg("--out")
        .arg(dir.path().join("scope.json"))
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("INTIGRITI_API_TOKEN") && stderr.contains("manual flow"));
    assert!(!dir.path().join("scope.json").exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_api_import_records_origin_without_credentials() -> Result<()> {
    let app = Router::new().route(
        "/v1/hackers/programs/acme/structured_scopes",
        get(|RawQuery(query): RawQuery| async move {
            if query.unwrap_or_default().contains("page%5Bnumber%5D=1") {
                r#"{"data":[{"id":"1","attributes":{"asset_type":"WILDCARD","asset_identifier":"*.acme.test","eligible_for_submission":true}}],"links":{"next":"more"}}"#
            } else {
                r#"{"data":[{"id":"2","attributes":{"asset_type":"URL","asset_identifier":"payments.acme.test","eligible_for_submission":false}}],"links":{}}"#
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}/", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await });

    let dir = tempfile::tempdir()?;
    let document = dir.path().join("scope.json");
    let output = tokio::task::spawn_blocking({
        let document = document.clone();
        move || {
            worker()
                .env("HACKERONE_API_USERNAME", "researcher")
                .env("HACKERONE_API_TOKEN", TOKEN)
                .args([
                    "import-platform-scope",
                    "--platform",
                    "hackerone",
                    "--program",
                    "acme",
                ])
                .args(["--api-loopback-origin", &origin, "--out"])
                .arg(&document)
                .output()
        }
    })
    .await??;
    let report = json(&output)?;
    assert_eq!(
        report["origin"],
        "api:v1/hackers/programs/acme/structured_scopes"
    );
    assert_eq!(report["audit"]["denied_rules"], 1);
    let written = std::fs::read_to_string(&document)?;
    for text in [
        written.as_str(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    ] {
        assert!(!text.contains(TOKEN) && !text.contains("researcher"));
    }
    Ok(())
}
