use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{ensure, Result};
use serde_json::Value;
use sqlx::SqlitePool;

fn worker() -> Command {
    Command::new(env!("CARGO_BIN_EXE_prometheus-worker"))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/web")
        .join(name)
}

fn report(output: &Output) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn import(db: &Path, source: &str, file: &str, run_key: &str, at: u64) -> Result<Output> {
    Ok(worker()
        .args(["web-inventory", "--scope"])
        .arg(fixture("web-scope.yaml"))
        .args(["--source", source, "--input"])
        .arg(fixture(file))
        .arg("--db")
        .arg(db)
        .args(["--run-key", run_key, "--observed-at", &at.to_string()])
        .output()?)
}

#[tokio::test]
async fn imports_record_new_and_changed_endpoints_without_secrets() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("inventory.sqlite");
    report(
        &worker()
            .args(["publish-scope", "--scope"])
            .arg(fixture("web-scope.yaml"))
            .arg("--db")
            .arg(&db)
            .output()?,
    )?;

    let dry = report(
        &worker()
            .args(["web-inventory", "--scope"])
            .arg(fixture("web-scope.yaml"))
            .args(["--source", "katana", "--dry-run", "--input"])
            .arg(fixture("katana-run1.jsonl"))
            .output()?,
    )?;
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["counts"]["endpoints"], 7);

    let first = report(&import(
        &db,
        "katana",
        "katana-run1.jsonl",
        "crawl-1",
        1_000,
    )?)?;
    assert_eq!(first["collector"], "katana_import");
    assert_eq!(first["deltas"]["new_asset"], 7);
    assert_eq!(first["counts"]["denied"], 1);

    // The script changed, `users/42` lost its `token` parameter and the invoice is new.
    let second = report(&import(
        &db,
        "katana",
        "katana-run2.jsonl",
        "crawl-2",
        2_000,
    )?)?;
    assert_eq!(second["deltas"]["changed_asset"], 1);
    assert_eq!(second["deltas"]["new_asset"], 2);

    // An exact retry replays; a reused key with another time collides; time must increase.
    let replay = report(&import(
        &db,
        "katana",
        "katana-run2.jsonl",
        "crawl-2",
        2_000,
    )?)?;
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["deltas"]["changed_asset"], 1);
    assert!(
        !import(&db, "katana", "katana-run2.jsonl", "crawl-2", 2_500)?
            .status
            .success()
    );
    assert!(
        !import(&db, "katana", "katana-run1.jsonl", "crawl-0", 1_500)?
            .status
            .success()
    );

    let har = report(&import(
        &db,
        "har",
        "browser-session.har",
        "browser-1",
        1_200,
    )?)?;
    assert_eq!(har["collector"], "har_import");
    assert_eq!(har["deltas"]["new_asset"], 3);

    let pool = SqlitePool::connect(&format!("sqlite://{}", db.display())).await?;
    let endpoints: i64 = sqlx::query_scalar("SELECT count(*) FROM endpoints")
        .fetch_one(&pool)
        .await?;
    assert_eq!(endpoints, 12);
    let partial_absences: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations WHERE collector IN ('katana_import', 'har_import')
         AND status <> 'present'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(partial_absences, 0);
    let shape: String = sqlx::query_scalar(
        "SELECT route_shape FROM endpoints WHERE canonical_route = 'POST https://app.acme.test/api/reset/[token]'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(shape, "https://app.acme.test /api/reset/{opaque}");

    // Both HTML pages carry a fingerprint and land in their own DOM clusters.
    let fingerprinted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations WHERE simhash IS NOT NULL AND length(structural_hash) = 64",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(fingerprinted, 2);
    let clusters = report(
        &worker()
            .args(["web-clusters", "--db"])
            .arg(&db)
            .args(["--program", "web-lab", "rebuild"])
            .output()?,
    )?;
    assert_eq!(clusters["placed"], 2);
    assert_eq!(clusters["algorithm_version"], "dom-cluster/1");

    // Observations are immutable.
    assert!(
        sqlx::query("UPDATE observations SET exact_hash = exact_hash")
            .execute(&pool)
            .await
            .is_err()
    );

    // Nothing stored anywhere contains query values, bodies, tokens or excluded hosts.
    let all: Vec<String> = sqlx::query_scalar(
        "SELECT coalesce(canonical_key, '') FROM assets
         UNION ALL SELECT metadata_json FROM observations
         UNION ALL SELECT canonical_route || route_shape || param_signature FROM endpoints
         UNION ALL SELECT details_json FROM audit_events
         UNION ALL SELECT coalesce(exit_metadata_json, '') FROM tool_runs
         UNION ALL SELECT audit_json || deltas_json FROM web_runs",
    )
    .fetch_all(&pool)
    .await?;
    let dump = all.join("\n");
    assert!(dump.contains("/api/reset/[token]") && dump.contains("web-body/1"));
    for secret in [
        "abc",
        "jane",
        "help@acme.test",
        "Q2xh9VtZbR4kLm8nPq1sT6uW",
        "Zk3pQ9xV7mWbT2rLs8YdN4aa",
        "SyntheticSessionValue",
        "Welcome",
        "admin.acme.test",
        "example.org",
    ] {
        assert!(!dump.contains(secret), "{secret}");
    }
    Ok(())
}
