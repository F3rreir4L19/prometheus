use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{ensure, Context, Result};
use serde_json::Value;

const BLOB: &str = "blake3:3333333333333333333333333333333333333333333333333333333333333333";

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

fn finding(db: &Path, args: &[&str]) -> Result<Output> {
    let mut command = worker();
    command.arg("finding").arg(args[0]).arg("--db").arg(db);
    Ok(command.args(&args[1..]).output()?)
}

#[test]
fn a_finding_is_opened_cited_and_held_for_review() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = temp.path().join("live.sqlite");
    refused(
        finding(&db, &["show", "--candidate", "missing"])?,
        "database does not exist",
    )?;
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

    let opened = report(finding(
        &db,
        &[
            "open",
            "--program",
            "lab-inventory",
            "--asset",
            "api.example.com",
            "--finding-type",
            "exposed-debug",
            "--triage-version",
            "rules-1",
        ],
    )?)?;
    assert_eq!(opened["state"], "candidate");
    let candidate = opened["candidate_id"].as_str().context("candidate")?;

    // The inventory observation is offered, then cited.
    let shown = report(finding(&db, &["show", "--candidate", candidate])?)?;
    let offered = shown["corroborating"].as_array().context("corroborating")?;
    assert_eq!(offered.len(), 1, "{shown}");
    assert_eq!(offered[0]["collector"], "local_inventory");
    let observation = offered[0]["observation_id"]
        .as_str()
        .context("observation")?;
    let cited = report(finding(
        &db,
        &[
            "cite",
            "--candidate",
            candidate,
            "--observation",
            observation,
            "--kind",
            "inventory-entry",
            "--blob",
            BLOB,
            "--reproducibility",
            "deterministic",
        ],
    )?)?;
    assert_eq!(cited["source"], "local_inventory");

    // One source is not enough, and no step may skip review.
    refused(
        finding(
            &db,
            &[
                "advance",
                "--candidate",
                candidate,
                "--to",
                "evidence-complete",
            ],
        )?,
        "InsufficientSources",
    )?;
    refused(
        finding(
            &db,
            &[
                "advance",
                "--candidate",
                candidate,
                "--to",
                "approved-for-validation",
            ],
        )?,
        "NotAllowed",
    )?;
    let plan = report(finding(
        &db,
        &[
            "plan",
            "--candidate",
            candidate,
            "--to",
            "evidence-complete",
        ],
    )?)?;
    assert_eq!(plan["needs_approval"], false);
    assert_eq!(plan["operation_hash"].as_str().map(str::len), Some(64));

    let shown = report(finding(&db, &["show", "--candidate", candidate])?)?;
    assert_eq!(shown["state"], "candidate");
    assert_eq!(shown["independent_sources"], 1);
    assert_eq!(shown["corroborating"].as_array().map(Vec::len), Some(0));
    Ok(())
}
