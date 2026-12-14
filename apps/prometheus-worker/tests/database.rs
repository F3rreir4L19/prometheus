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

fn populated(dir: &Path) -> Result<PathBuf> {
    let db = dir.join("live.sqlite");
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
    Ok(db)
}

#[test]
fn backup_verify_restore_and_drill() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = populated(temp.path())?;
    let backups = temp.path().join("backups");
    fs::create_dir(&backups)?;

    let backup = report(
        worker()
            .args(["db", "backup", "--db"])
            .arg(&db)
            .arg("--out")
            .arg(&backups)
            .output()?,
    )?;
    assert!(backup["rows"].as_u64().context("rows")? > 0);
    let file = PathBuf::from(backup["backup"].as_str().context("path")?);
    let verified = report(
        worker()
            .args(["db", "verify", "--backup"])
            .arg(&file)
            .output()?,
    )?;
    assert_eq!(verified["file_blake3"], backup["file_blake3"]);

    let drill = report(
        worker()
            .args(["db", "drill", "--db"])
            .arg(&db)
            .arg("--backups")
            .arg(&backups)
            .output()?,
    )?;
    assert_eq!(drill["ok"], true);
    assert_eq!(drill["file_blake3"], backup["file_blake3"]);
    let tables = drill["history"]["append_only_tables"]
        .as_array()
        .context("tables")?;
    assert!(tables.contains(&Value::from("audit_events")));
    assert!(drill["history"]["rows_checked"].as_u64().context("rows")? > 0);
    // The drill leaves nothing behind beside the backup and its manifest.
    assert_eq!(fs::read_dir(&backups)?.count(), 2);

    // A drill that cannot meet the RTO reports and fails.
    let slow = worker()
        .args(["db", "drill", "--rto-seconds", "0", "--db"])
        .arg(&db)
        .arg("--backups")
        .arg(&backups)
        .output()?;
    assert!(!slow.status.success());
    let slow: Value = serde_json::from_slice(&slow.stdout)?;
    assert_eq!(
        (slow["rto_ok"].clone(), slow["ok"].clone()),
        (false.into(), false.into())
    );

    let restored = temp.path().join("restored.sqlite");
    let restore = report(
        worker()
            .args(["db", "restore", "--backup"])
            .arg(&file)
            .arg("--to")
            .arg(&restored)
            .output()?,
    )?;
    assert_eq!(restore["rows"], backup["rows"]);
    let again = worker()
        .args(["db", "restore", "--backup"])
        .arg(&file)
        .arg("--to")
        .arg(&restored)
        .output()?;
    assert!(!again.status.success(), "restore never overwrites");

    let mut bytes = fs::read(&file)?;
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&file, bytes)?;
    let tampered = worker()
        .args(["db", "verify", "--backup"])
        .arg(&file)
        .output()?;
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("FileDigest"));
    Ok(())
}

#[test]
fn write_commands_are_counted_and_reported() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = populated(temp.path())?;
    // A run key reused with different contents fails without competing for the lock long.
    let other = temp.path().join("other.txt");
    fs::write(&other, b"other.example.com\n")?;
    let collision = worker()
        .args(["passive-sync", "--scope"])
        .arg(fixture("lab-passive-scope.yaml"))
        .arg("--db")
        .arg(&db)
        .arg("--inventory")
        .arg(&other)
        .args(["--run-key", "first", "--observed-at", "10", "--complete"])
        .output()?;
    assert!(!collision.status.success());
    // A run that commits but cannot notify the control service still counts as written.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let unnotified = worker()
        .args(["passive-sync", "--scope"])
        .arg(fixture("lab-passive-scope.yaml"))
        .arg("--db")
        .arg(&db)
        .arg("--inventory")
        .arg(fixture("passive-domains.txt"))
        .args(["--run-key", "second", "--observed-at", "20", "--complete"])
        .arg("--control-url")
        .arg(format!("http://{closed}"))
        .env("PROMETHEUS_WORKER_ID", "synthetic-worker")
        .env("PROMETHEUS_CONTROL_KEY_ID", "synthetic-key")
        .env(
            "PROMETHEUS_CONTROL_KEY",
            "synthetic-signing-key-for-tests-only-0123456789",
        )
        .output()?;
    assert!(!unnotified.status.success());
    let stderr = String::from_utf8_lossy(&unnotified.stderr);
    assert!(stderr.contains("already committed"), "{stderr}");
    // A dry run writes nothing and is not counted.
    report(
        worker()
            .args(["passive-sync", "--scope"])
            .arg(fixture("lab-passive-scope.yaml"))
            .arg("--dry-run")
            .arg("--fixture")
            .arg(fixture("passive-domains.txt"))
            .output()?,
    )?;

    let contention = report(
        worker()
            .args(["db", "contention", "--db"])
            .arg(&db)
            .output()?,
    )?;
    assert_eq!(contention["writes"], 3, "{contention}");
    assert_eq!(contention["busy"], 0);
    assert_eq!(contention["failed"], 1);
    assert_eq!(contention["sufficient"], false);
    assert_eq!(contention["exceeds_threshold"], false);
    let operations = contention["operations"].as_array().context("operations")?;
    let names: Vec<&str> = operations
        .iter()
        .filter_map(|operation| operation["operation"].as_str())
        .collect();
    assert_eq!(names, ["passive-sync", "publish-scope"]);
    Ok(())
}

#[test]
fn review_writes_are_counted_and_reads_are_not() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = populated(temp.path())?;
    let run = |args: &[&str]| -> Result<Output> {
        let mut command = worker();
        command.args(args).arg("--db").arg(&db);
        Ok(command.output()?)
    };
    let opened = report(run(&[
        "finding",
        "open",
        "--program",
        "lab-inventory",
        "--asset",
        "api.example.com",
        "--finding-type",
        "exposed-debug",
        "--triage-version",
        "rules-1",
    ])?)?;
    let candidate = opened["candidate_id"].as_str().context("candidate")?;
    // A refused write is counted as failed.
    let refused = run(&[
        "finding",
        "open",
        "--program",
        "lab-inventory",
        "--asset",
        "unknown.example.com",
        "--finding-type",
        "exposed-debug",
        "--triage-version",
        "rules-1",
    ])?;
    assert!(!refused.status.success());
    report(run(&[
        "calibration",
        "disposition",
        "--candidate",
        candidate,
        "--analyzer",
        "rules-1",
        "--disposition",
        "dismiss",
    ])?)?;
    // `web-clusters` takes the database before its subcommand.
    report(
        worker()
            .args(["web-clusters", "--db"])
            .arg(&db)
            .args(["--program", "lab-inventory", "rebuild"])
            .output()?,
    )?;
    let unknown_review = worker()
        .args(["approval", "--db"])
        .arg(&db)
        .args([
            "issue",
            "--program",
            "lab-inventory",
            "--review",
            "missing-review",
        ])
        .arg("--operation-hash")
        .arg("a".repeat(64))
        .output()?;
    let stderr = String::from_utf8_lossy(&unknown_review.stderr);
    assert!(stderr.contains("review does not exist"), "{stderr}");
    // A write whose output cannot be printed still committed, and is counted as committed.
    let full = worker()
        .args([
            "finding",
            "open",
            "--program",
            "lab-inventory",
            "--asset",
            "api.example.com",
            "--finding-type",
            "open-redirect",
            "--triage-version",
            "rules-1",
            "--db",
        ])
        .arg(&db)
        .stdout(fs::OpenOptions::new().write(true).open("/dev/full")?)
        .output()?;
    let stderr = String::from_utf8_lossy(&full.stderr);
    assert!(
        !full.status.success() && !stderr.contains("panicked"),
        "{stderr}"
    );
    assert!(stderr.contains("already committed"), "{stderr}");
    // Reads are never counted, whatever their outcome.
    report(run(&["finding", "show", "--candidate", candidate])?)?;
    report(run(&["calibration", "report"])?)?;
    report(run(&["dashboard", "--format", "json"])?)?;
    assert!(!run(&["report", "show", "--candidate", candidate])?
        .status
        .success());

    let contention = report(run(&["db", "contention"])?)?;
    let counts: Vec<(String, u64, u64)> = contention["operations"]
        .as_array()
        .context("operations")?
        .iter()
        .map(|operation| {
            (
                operation["operation"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                operation["committed"].as_u64().unwrap_or_default(),
                operation["failed"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    let expected = [
        ("approval-issue", 0, 1),
        ("calibration", 1, 0),
        ("finding", 2, 1),
        ("passive-sync", 1, 0),
        ("publish-scope", 1, 0),
        ("web-clusters", 1, 0),
    ];
    assert_eq!(
        counts,
        expected.map(|(name, committed, failed)| (name.to_owned(), committed, failed)),
        "{contention}"
    );
    Ok(())
}
