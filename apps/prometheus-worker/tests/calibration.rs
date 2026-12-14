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

#[test]
fn calibration_is_recorded_in_order_and_reported_in_counts() -> Result<()> {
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
    let candidate = opened["candidate_id"]
        .as_str()
        .context("no candidate ID")?
        .to_owned();
    let calibrate = |args: &[&str]| -> Result<Output> {
        Ok(worker()
            .arg("calibration")
            .args(args)
            .arg("--db")
            .arg(&db)
            .output()?)
    };

    let disposed = report(calibrate(&[
        "disposition",
        "--candidate",
        &candidate,
        "--analyzer",
        "rules-1",
        "--disposition",
        "dismiss",
    ])?)?;
    ensure!(disposed["replayed"] == false && disposed["disposition"] == "dismiss");

    let premature = calibrate(&[
        "verdict",
        "--candidate",
        &candidate,
        "--reviewer",
        "reviewer-1",
        "--verdict",
        "valid",
    ])?;
    ensure!(!premature.status.success(), "valid without validation");
    ensure!(String::from_utf8_lossy(&premature.stderr).contains("NotValidated"));

    let judged = report(calibrate(&[
        "verdict",
        "--candidate",
        &candidate,
        "--reviewer",
        "reviewer-1",
        "--verdict",
        "invalid",
    ])?)?;
    ensure!(judged["verdict"] == "invalid");
    let hindsight = calibrate(&[
        "disposition",
        "--candidate",
        &candidate,
        "--analyzer",
        "model-a",
        "--disposition",
        "needs-human-review",
    ])?;
    ensure!(String::from_utf8_lossy(&hindsight.stderr).contains("AlreadyJudged"));

    let calibration = report(calibrate(&["report", "--program", "lab-inventory"])?)?;
    let rules = &calibration["analyzers"][0];
    ensure!(rules["analyzer"] == "rules-1", "{calibration}");
    ensure!(rules["judged"] == 1 && rules["false_dismissals"] == 0);
    ensure!(rules["dismissal_precision"] == serde_json::json!({"hits": 1, "of": 1}));

    let out = temp.path().join("painel.html");
    let written = worker()
        .args(["dashboard", "--db"])
        .arg(&db)
        .arg("--out")
        .arg(&out)
        .output()?;
    ensure!(written.status.success());
    let html = fs::read_to_string(&out)?;
    ensure!(html.contains("Calibração da análise") && html.contains("<code>rules-1</code>"));
    ensure!(html.contains("1 de 1 (100%)"));
    for private in [
        "example.com",
        "exposed-debug",
        "reviewer-1",
        candidate.as_str(),
    ] {
        ensure!(!html.contains(private), "{private} reached the dashboard");
        ensure!(
            !calibration.to_string().contains(private),
            "{private} reached the report"
        );
    }
    Ok(())
}
