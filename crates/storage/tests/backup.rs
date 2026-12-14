//! Backup, restore and failure drills on file-backed WAL databases.
#![allow(clippy::expect_used)]

use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
};

use anyhow::Result;
use sqlx::SqlitePool;
use storage::{
    check_history, create_backup, manifest_path, open_local, read_manifest, restore_backup,
    verify_backup, BackupFault, StorageError,
};

const CHILD_ENV: &str = "PROMETHEUS_CRASH_CHILD_DB";

fn clock() -> Result<u64, StorageError> {
    Ok(1_000)
}

async fn seed(pool: &SqlitePool, audits: u32) -> Result<()> {
    sqlx::raw_sql(
        "INSERT OR IGNORE INTO programs VALUES ('p', 'manual', 'lab', 'active', 'lab');
         INSERT OR IGNORE INTO scope_snapshots
            (id, program_id, source, source_hash, fetched_at, valid_from, expires_at, supersedes_id)
            VALUES ('s1', 'p', 'manual_reviewed', 'digest', 0, 0, 10, NULL);
         INSERT OR IGNORE INTO assets VALUES ('a1', 'p', 'host', 'lab.example', 1, 1);
         INSERT OR IGNORE INTO observations
            (id, program_id, asset_id, scope_snapshot_id, observed_at, collector, status, metadata_json)
            VALUES ('o1', 'p', 'a1', 's1', 1, 'fixture', 'present', '{\"note\":\"a,b''c\"}');",
    )
    .execute(pool)
    .await?;
    for index in 0..audits {
        insert_audit(pool, index).await?;
    }
    Ok(())
}

async fn insert_audit(pool: &SqlitePool, index: u32) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision)
         VALUES (?1, 's1', ?2, 'drill', 'UNKNOWN')",
    )
    .bind(format!("audit-{index:08}"))
    .bind(i64::from(index))
    .execute(pool)
    .await?;
    Ok(())
}

async fn count(pool: &SqlitePool, table: &str) -> Result<i64> {
    Ok(sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await?)
}

fn fault(result: Result<impl std::fmt::Debug, StorageError>) -> Option<BackupFault> {
    match result {
        Err(StorageError::InvalidBackup(fault)) => Some(fault),
        _ => None,
    }
}

#[tokio::test]
async fn backup_restores_with_identical_contents_and_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("live.sqlite");
    let pool = open_local(&live).await?;
    seed(&pool, 50).await?;
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    assert_eq!(manifest.created_at, 1_000);
    assert_eq!(read_manifest(&backup)?, manifest);
    verify_backup(&backup, &manifest).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&backup, &manifest_path(&backup)] {
            assert_eq!(fs::metadata(file)?.permissions().mode() & 0o777, 0o600);
        }
    }
    let audit = manifest
        .tables
        .iter()
        .find(|table| table.name == "audit_events")
        .expect("audit table");
    assert_eq!(audit.rows, 50);

    // Writes after the snapshot do not break the history check: the backup is a prefix.
    insert_audit(&pool, 50).await?;
    let restored = dir.path().join("restored.sqlite");
    let report = restore_backup(&backup, &manifest, &restored).await?;
    assert_eq!(report.rows, manifest.rows());
    let history = check_history(&live, &restored).await?;
    assert!(history
        .append_only_tables
        .contains(&"audit_events".to_owned()));
    assert!(history
        .append_only_tables
        .contains(&"observations".to_owned()));
    assert!(history.rows_checked >= 52);

    let reopened = open_local(&restored).await?;
    assert_eq!(count(&reopened, "audit_events").await?, 50);
    // Append-only triggers survive the restore.
    assert!(sqlx::query("DELETE FROM audit_events")
        .execute(&reopened)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn backup_is_a_consistent_snapshot_under_concurrent_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("live.sqlite");
    let pool = open_local(&live).await?;
    seed(&pool, 0).await?;
    let writer = {
        let pool = pool.clone();
        tokio::spawn(async move {
            for index in 0..400 {
                insert_audit(&pool, index).await?;
            }
            anyhow::Ok(())
        })
    };
    let mut manifests = Vec::new();
    for round in 0..4 {
        let backup = dir.path().join(format!("backup-{round}.sqlite"));
        manifests.push((backup.clone(), create_backup(&pool, &backup, clock).await?));
        tokio::task::yield_now().await;
    }
    writer.await??;
    for (backup, manifest) in &manifests {
        verify_backup(backup, manifest).await?;
        let restored = dir.path().join(format!(
            "restored-{}",
            backup.file_name().and_then(|n| n.to_str()).unwrap_or("x")
        ));
        restore_backup(backup, manifest, &restored).await?;
        check_history(&live, &restored).await?;
    }
    Ok(())
}

#[tokio::test]
async fn tampered_backups_and_manifests_are_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = open_local(&dir.path().join("live.sqlite")).await?;
    seed(&pool, 20).await?;
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;

    let mut bytes = fs::read(&backup)?;
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x01;
    let flipped = dir.path().join("flipped.sqlite");
    fs::write(&flipped, &bytes)?;
    assert_eq!(
        fault(verify_backup(&flipped, &manifest).await),
        Some(BackupFault::FileDigest)
    );
    let target = dir.path().join("restored.sqlite");
    assert_eq!(
        fault(restore_backup(&flipped, &manifest, &target).await),
        Some(BackupFault::FileDigest)
    );
    assert!(!target.exists());
    assert!(!dir.path().join(".restored.sqlite.partial").exists());

    let mut tables = manifest.clone();
    tables.tables[0].rows += 1;
    assert_eq!(
        fault(verify_backup(&backup, &tables).await),
        Some(BackupFault::Tables)
    );
    let mut schema = manifest.clone();
    schema.schema_blake3 = "0".repeat(64);
    assert_eq!(
        fault(verify_backup(&backup, &schema).await),
        Some(BackupFault::Schema)
    );
    let mut migrations = manifest.clone();
    migrations.migrations.pop();
    assert_eq!(
        fault(verify_backup(&backup, &migrations).await),
        Some(BackupFault::Migrations)
    );

    fs::write(manifest_path(&flipped), b"{\"format\":\"other\"}")?;
    assert_eq!(fault(read_manifest(&flipped)), Some(BackupFault::Manifest));
    Ok(())
}

#[tokio::test]
async fn targets_and_stale_sidecars_are_never_overwritten() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = open_local(&dir.path().join("live.sqlite")).await?;
    seed(&pool, 3).await?;
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    assert!(matches!(
        create_backup(&pool, &backup, clock).await,
        Err(StorageError::BackupTargetExists)
    ));

    let restored = dir.path().join("restored.sqlite");
    fs::write(dir.path().join("restored.sqlite-wal"), b"stale")?;
    assert!(matches!(
        restore_backup(&backup, &manifest, &restored).await,
        Err(StorageError::BackupTargetExists)
    ));
    fs::remove_file(dir.path().join("restored.sqlite-wal"))?;
    restore_backup(&backup, &manifest, &restored).await?;
    assert!(matches!(
        restore_backup(&backup, &manifest, &restored).await,
        Err(StorageError::BackupTargetExists)
    ));
    Ok(())
}

#[tokio::test]
async fn history_check_detects_lost_append_only_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("live.sqlite");
    let pool = open_local(&live).await?;
    seed(&pool, 5).await?;
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    let restored = dir.path().join("restored.sqlite");
    restore_backup(&backup, &manifest, &restored).await?;

    // Only an administrator bypassing the triggers can do this; the drill must notice.
    sqlx::raw_sql(
        "DROP TRIGGER audit_no_delete;
         DELETE FROM audit_events WHERE id = 'audit-00000002';",
    )
    .execute(&pool)
    .await?;
    assert_eq!(
        fault(check_history(&live, &restored).await),
        Some(BackupFault::History)
    );
    Ok(())
}

#[tokio::test]
async fn backups_from_unknown_migrations_are_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = open_local(&dir.path().join("live.sqlite")).await?;
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (9999, 'from a newer binary', 1, X'00', 0)",
    )
    .execute(&pool)
    .await?;
    let backup = dir.path().join("backup.sqlite");
    assert_eq!(
        fault(create_backup(&pool, &backup, clock).await),
        Some(BackupFault::Migrations)
    );
    assert!(!backup.exists() && !dir.path().join(".backup.sqlite.partial").exists());
    Ok(())
}

#[tokio::test]
async fn mutable_but_undeletable_rows_are_checked_by_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("live.sqlite");
    let pool = open_local(&live).await?;
    seed(&pool, 2).await?;
    sqlx::raw_sql(
        "CREATE TABLE ledger (id TEXT PRIMARY KEY NOT NULL, state TEXT NOT NULL);
         CREATE TRIGGER ledger_no_delete BEFORE DELETE ON ledger
         BEGIN SELECT RAISE(ABORT, 'ledger rows are kept'); END;
         INSERT INTO ledger VALUES ('l1', 'pending'), ('l2', 'pending');",
    )
    .execute(&pool)
    .await?;
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    let restored = dir.path().join("restored.sqlite");
    restore_backup(&backup, &manifest, &restored).await?;

    // State changes after the snapshot are legitimate for a delete-only guard.
    sqlx::query("UPDATE ledger SET state = 'consumed' WHERE id = 'l1'")
        .execute(&pool)
        .await?;
    let history = check_history(&live, &restored).await?;
    assert!(history.identity_tables.contains(&"ledger".to_owned()));
    assert!(!history.append_only_tables.contains(&"ledger".to_owned()));
    // tool_runs is guarded only conditionally (WHEN on its own line), so it is not checked.
    assert!(!history.append_only_tables.contains(&"tool_runs".to_owned()));
    assert!(!history.identity_tables.contains(&"tool_runs".to_owned()));

    sqlx::raw_sql("DROP TRIGGER ledger_no_delete; DELETE FROM ledger WHERE id = 'l2';")
        .execute(&pool)
        .await?;
    assert_eq!(
        fault(check_history(&live, &restored).await),
        Some(BackupFault::History)
    );
    Ok(())
}

#[tokio::test]
async fn a_competing_restore_never_removes_another_partial_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = open_local(&dir.path().join("live.sqlite")).await?;
    seed(&pool, 2).await?;
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    let partial = dir.path().join(".restored.sqlite.partial");
    fs::write(&partial, b"owned by another restore")?;
    assert!(matches!(
        restore_backup(&backup, &manifest, &dir.path().join("restored.sqlite")).await,
        Err(StorageError::Io(_))
    ));
    assert_eq!(fs::read(&partial)?, b"owned by another restore");
    Ok(())
}

/// Child half of the crash drill: commits audit rows one by one and reports each commit.
#[tokio::test]
async fn crash_drill_child() -> Result<()> {
    let Some(path) = std::env::var_os(CHILD_ENV) else {
        return Ok(());
    };
    let pool = open_local(Path::new(&path)).await?;
    seed(&pool, 0).await?;
    for index in 0.. {
        insert_audit(&pool, index).await?;
        println!("committed {index}");
    }
    Ok(())
}

#[tokio::test]
async fn sigkill_during_writes_loses_no_committed_row() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let live = dir.path().join("live.sqlite");
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "crash_drill_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, &live)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let mut last = None;
    for line in BufReader::new(stdout).lines() {
        if let Some(index) = line?.strip_prefix("committed ") {
            last = Some(index.parse::<i64>()?);
            if last >= Some(300) {
                break;
            }
        }
    }
    child.kill()?;
    child.wait()?;
    let last = last.expect("the child committed rows");

    let pool = open_local(&live).await?;
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await?;
    assert_eq!(integrity, "ok");
    let rows = count(&pool, "audit_events").await?;
    assert!(rows > last, "{rows} rows after commit {last}");
    // No gap: every committed index is present, and at most the in-flight one follows.
    let max: i64 = sqlx::query_scalar("SELECT max(occurred_at) FROM audit_events")
        .fetch_one(&pool)
        .await?;
    assert_eq!(max + 1, rows);

    let backup = dir.path().join("after-crash.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    let restored = dir.path().join("restored.sqlite");
    restore_backup(&backup, &manifest, &restored).await?;
    check_history(&live, &restored).await?;
    Ok(())
}

/// Timed drill at scale for the research note. Run with
/// `PROMETHEUS_DRILL_ROWS=1000000 cargo test --release -p storage --test backup -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "benchmark"]
async fn drill_at_scale() -> Result<()> {
    let rows: i64 = std::env::var("PROMETHEUS_DRILL_ROWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100_000);
    let dir = tempfile::tempdir_in(std::env::var_os("PROMETHEUS_DRILL_DIR").unwrap_or(".".into()))?;
    let live = dir.path().join("live.sqlite");
    let pool = open_local(&live).await?;
    seed(&pool, 0).await?;
    let started = std::time::Instant::now();
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1)
         INSERT INTO assets SELECT 'asset-' || i, 'p', 'host', 'h' || i || '.lab.example', i, i FROM n",
    )
    .bind(rows)
    .execute(&pool)
    .await?;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1)
         INSERT INTO observations
            (id, program_id, asset_id, scope_snapshot_id, observed_at, collector, status, metadata_json)
         SELECT 'obs-' || i, 'p', 'asset-' || i, 's1', i, 'fixture', 'present',
                json_object('fingerprint', hex(randomblob(16))) FROM n",
    )
    .bind(rows)
    .execute(&pool)
    .await?;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1)
         INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision, details_json)
         SELECT 'audit-' || i, 's1', i, 'drill', 'UNKNOWN', json_object('n', i) FROM n",
    )
    .bind(rows)
    .execute(&pool)
    .await?;
    let populate = started.elapsed();
    let live_bytes = fs::metadata(&live)?.len();

    let started = std::time::Instant::now();
    let backup = dir.path().join("backup.sqlite");
    let manifest = create_backup(&pool, &backup, clock).await?;
    let backup_time = started.elapsed();
    let started = std::time::Instant::now();
    let restored = dir.path().join("restored.sqlite");
    restore_backup(&backup, &manifest, &restored).await?;
    let restore_time = started.elapsed();
    let started = std::time::Instant::now();
    let history = check_history(&live, &restored).await?;
    let history_time = started.elapsed();
    let started = std::time::Instant::now();
    open_local(&restored).await?.close().await;
    let open_time = started.elapsed();
    println!(
        "{}",
        serde_json::json!({
            "rows_per_table": rows,
            "manifest_rows": manifest.rows(),
            "live_bytes": live_bytes,
            "backup_bytes": manifest.file_bytes,
            "populate_s": populate.as_secs_f64(),
            "backup_s": backup_time.as_secs_f64(),
            "restore_verified_s": restore_time.as_secs_f64(),
            "history_s": history_time.as_secs_f64(),
            "history_rows": history.rows_checked,
            "open_s": open_time.as_secs_f64(),
            "rto_s": (restore_time + history_time + open_time).as_secs_f64(),
        })
    );
    Ok(())
}
