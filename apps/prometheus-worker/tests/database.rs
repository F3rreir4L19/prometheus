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
