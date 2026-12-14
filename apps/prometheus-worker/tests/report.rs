use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{ensure, Context, Result};
use serde_json::Value;

fn worker() -> Command {
    Command::new(env!("CARGO_BIN_EXE_prometheus-worker"))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
}

fn report(output: Output) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn refused(output: Output, fault: &str) -> Result<()> {
    ensure!(!output.status.success(), "the command was accepted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(stderr.contains(fault), "{stderr}");
    Ok(())
}

#[test]
fn drafts_wait_for_human_validation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = temp.path().join("live.sqlite");
    let scope = fixture("lab-passive-scope.yaml");
    report(
        worker()
            .args(["publish-scope", "--scope"])
            .arg(&scope)
            .arg("--db")
            .arg(&db)
            .output()?,
    )?;
    report(
        worker()
            .args(["passive-sync", "--scope"])
            .arg(&scope)
            .arg("--db")
            .arg(&db)
            .arg("--inventory")
            .arg(fixture("passive-domains.txt"))
            .args(["--run-key", "first", "--observed-at", "10", "--complete"])
            .output()?,
    )?;
    let opened = report(
        worker()
            .args(["finding", "open", "--db"])
            .arg(&db)
            .args([
                "--program",
                "lab-inventory",
                "--asset",
                "api.example.com",
                "--finding-type",
                "exposed-debug",
                "--triage-version",
                "rules-1",
            ])
            .output()?,
    )?;
    let candidate = opened["candidate_id"].as_str().context("candidate")?;

    let draft = temp.path().join("draft.json");
    fs::write(
        &draft,
        r#"{"title":"Debug endpoint","claims":[{"key":"summary","section":"summary",
            "text":"The debug page answers without a session.","evidence":["missing"]}]}"#,
    )?;
    let save = |path: &Path| {
        worker()
            .args(["report", "draft", "--db"])
            .arg(&db)
            .args(["--candidate", candidate, "--file"])
            .arg(path)
            .output()
    };
    refused(save(&draft)?, "NotValidated")?;
    // Unknown fields are refused before the database is touched.
    let extra = temp.path().join("extra.json");
    fs::write(
        &extra,
        r#"{"title":"Debug endpoint","submit":true,"claims":[]}"#,
    )?;
    refused(save(&extra)?, "not a valid report document")?;
    // A parse error never echoes the draft, which may hold a secret.
    let marker = format!("{}{}", "ghp_", "Zx9".repeat(12));
    for body in [
        format!(r#"{{"title":"t","{marker}":1,"claims":[]}}"#),
        format!(
            r#"{{"title":"t","claims":[{{"key":"k","section":"{marker}","text":"x","evidence":[]}}]}}"#
        ),
        format!(r#"{{"title":"{marker}"#),
    ] {
        fs::write(&extra, body)?;
        let output = save(&extra)?;
        ensure!(!output.status.success(), "the command was accepted");
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(stderr.contains("not a valid report document"), "{stderr}");
        ensure!(
            !stderr.contains(&marker) && !stderr.contains("Zx9"),
            "{stderr}"
        );
    }
    refused(
        worker()
            .args(["report", "show", "--db"])
            .arg(&db)
            .args(["--candidate", candidate])
            .output()?,
        "NoDraft",
    )?;
    Ok(())
}
