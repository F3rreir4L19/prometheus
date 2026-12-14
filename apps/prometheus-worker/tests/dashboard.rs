use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{ensure, Result};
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

#[test]
fn the_dashboard_is_written_from_aggregates_only() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = temp.path().join("live.sqlite");
    let out = temp.path().join("painel.html");
    let missing = worker()
        .args(["dashboard", "--db"])
        .arg(&db)
        .arg("--out")
        .arg(&out)
        .output()?;
    ensure!(!missing.status.success() && !db.exists() && !out.exists());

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
    report(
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

    let json = report(
        worker()
            .args(["dashboard", "--format", "json", "--days", "30", "--db"])
            .arg(&db)
            .output()?,
    )?;
    let program = &json["programs"][0];
    ensure!(program["program_id"] == "lab-inventory", "{json}");
    ensure!(program["candidates"] == 1 && program["assets"].as_u64() > Some(0));
    ensure!(json["collectors"][0]["collector"] == "local_inventory");

    let needs_out = worker().args(["dashboard", "--db"]).arg(&db).output()?;
    ensure!(!needs_out.status.success());
    let written = worker()
        .args(["dashboard", "--db"])
        .arg(&db)
        .arg("--out")
        .arg(&out)
        .output()?;
    ensure!(
        written.status.success(),
        "{}",
        String::from_utf8_lossy(&written.stderr)
    );
    let html = fs::read_to_string(&out)?;
    ensure!(html.contains("lab-inventory") && html.contains("Candidato"));
    for private in ["example.com", "münchen", "exposed-debug"] {
        ensure!(!html.contains(private), "{private} reached the dashboard");
        ensure!(
            !json.to_string().contains(private),
            "{private} reached the JSON"
        );
    }
    let leftovers = fs::read_dir(temp.path())?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".partial"))
        .count();
    ensure!(leftovers == 0, "a temporary dashboard was left behind");

    let before = fs::read(&db)?;
    let relative = temp.path().join(".").join("live.sqlite");
    for target in [db.clone(), relative, temp.path().join("live.sqlite-wal")] {
        let refused = worker()
            .args(["dashboard", "--db"])
            .arg(&db)
            .arg("--out")
            .arg(&target)
            .output()?;
        ensure!(!refused.status.success(), "{target:?} was accepted");
    }
    ensure!(fs::read(&db)? == before, "the database was touched");
    Ok(())
}
