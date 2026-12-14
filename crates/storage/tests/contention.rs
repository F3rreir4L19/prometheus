//! Write outcome counters and the SQLITE_BUSY criterion of ADR 0002.
#![allow(clippy::expect_used)]

use std::{
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::Result;
use sqlx::{sqlite::SqliteConnectOptions, Connection, SqliteConnection, SqlitePool};
use storage::{
    contention_report, create_backup, is_busy_error, open_local, record_write_outcome,
    StorageError, WriteOutcome,
};

const CHILD_ENV: &str = "PROMETHEUS_CONTENTION_CHILD_DB";
const DAY: u64 = 86_400;

async fn seed(pool: &SqlitePool) -> Result<()> {
    sqlx::raw_sql(
        "INSERT OR IGNORE INTO programs VALUES ('p', 'manual', 'lab', 'active', 'lab');
         INSERT OR IGNORE INTO scope_snapshots
            (id, program_id, source, source_hash, fetched_at, valid_from, expires_at, supersedes_id)
            VALUES ('s1', 'p', 'manual_reviewed', 'digest', 0, 0, 10, NULL);",
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
async fn busy_errors_are_recognized_through_wrappers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("live.sqlite");
    let pool = open_local(&path).await?;
    seed(&pool).await?;
    let mut holder = pool.acquire().await?;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *holder).await?;
    let mut impatient = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&path)
            .busy_timeout(Duration::ZERO),
    )
    .await?;
    let error = sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut impatient)
        .await
        .expect_err("the write lock is held");
    assert!(is_busy_error(&error));
    let wrapped = StorageError::from(error);
    assert!(wrapped.is_busy());
    let chained = anyhow::Error::from(wrapped).context("ingestion failed");
    assert!(chained.chain().any(is_busy_error));
    sqlx::query("ROLLBACK").execute(&mut *holder).await?;

    let constraint =
        sqlx::query("INSERT INTO programs VALUES ('p', 'manual', 'lab', 'active', 'lab')")
            .execute(&pool)
            .await
            .expect_err("duplicate key");
    assert!(!is_busy_error(&constraint));
    assert!(!StorageError::InactiveScope.is_busy());
    Ok(())
}

#[tokio::test]
async fn report_applies_the_one_percent_rule_on_a_full_window() -> Result<()> {
    let pool = storage::open_in_memory().await?;
    let today = 20 * DAY;
    // 99 commits and 1 busy spread over the last seven days: exactly 1%, not above it.
    for index in 0..99u64 {
        let day = today - (index % 7) * DAY;
        record_write_outcome(&pool, "passive-sync", WriteOutcome::Committed, || Ok(day)).await?;
    }
    record_write_outcome(&pool, "publish-scope", WriteOutcome::Busy, || Ok(today)).await?;
    // Failures that never competed for the lock do not dilute the rate.
    for _ in 0..50 {
        record_write_outcome(&pool, "passive-sync", WriteOutcome::Failed, || Ok(today)).await?;
    }
    let report = contention_report(&pool, today, 7).await?;
    assert_eq!((report.writes, report.busy, report.failed), (100, 1, 50));
    assert_eq!(report.busy_bps, 100);
    assert!(report.sufficient && !report.exceeds_threshold);
    assert_eq!(report.operations.len(), 2);

    record_write_outcome(&pool, "passive-sync", WriteOutcome::Busy, || Ok(today)).await?;
    let report = contention_report(&pool, today, 7).await?;
    assert!(report.exceeds_threshold, "{report:?}");

    // Days outside the window are ignored; a window younger than seven days is not sufficient.
    let later = contention_report(&pool, today + 30 * DAY, 7).await?;
    assert_eq!(later.writes, 0);
    let fresh = storage::open_in_memory().await?;
    for _ in 0..200 {
        record_write_outcome(&fresh, "passive-sync", WriteOutcome::Busy, || Ok(today)).await?;
    }
    let young = contention_report(&fresh, today, 7).await?;
    assert!(!young.sufficient && !young.exceeds_threshold);

    for invalid in [
        "UPDATE write_outcomes SET busy = 0",
        "UPDATE write_outcomes SET day = day + 1",
        "DELETE FROM write_outcomes",
    ] {
        assert!(
            sqlx::query(invalid).execute(&pool).await.is_err(),
            "{invalid}"
        );
    }
    assert!(
        record_write_outcome(&pool, "Bad Name", WriteOutcome::Committed, || Ok(today))
            .await
            .is_err()
    );
    Ok(())
}

/// One writer process: batched ingestion-sized transactions, each outcome counted.
#[tokio::test]
async fn contention_child() -> Result<()> {
    let Some(path) = std::env::var_os(CHILD_ENV) else {
        return Ok(());
    };
    let transactions: u32 = env_or("PROMETHEUS_CONTENTION_TXNS", 25);
    let batch: u32 = env_or("PROMETHEUS_CONTENTION_BATCH", 200);
    let pool = open_local(Path::new(&path)).await?;
    let worker = std::process::id();
    for round in 0..transactions {
        let result = async {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            sqlx::query(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1)
                 INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision)
                 SELECT printf('a-%d-%d-%d', ?2, ?3, i), 's1', i, 'load', 'UNKNOWN' FROM n",
            )
            .bind(batch)
            .bind(worker)
            .bind(round)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok::<_, StorageError>(())
        }
        .await;
        let outcome = match &result {
            Ok(()) => WriteOutcome::Committed,
            Err(error) if error.is_busy() => WriteOutcome::Busy,
            Err(_) => WriteOutcome::Failed,
        };
        // Counting is itself a write; like the worker, retry it and never fail the run on it.
        let mut recorded = false;
        for _ in 0..3 {
            if record_write_outcome(&pool, "load", outcome, storage::unix_time_seconds)
                .await
                .is_ok()
            {
                recorded = true;
                break;
            }
        }
        if !recorded {
            eprintln!("unrecorded {outcome:?}");
        }
    }
    Ok(())
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Several writer processes and online backups at once. Scale with
/// `PROMETHEUS_CONTENTION_WRITERS`, `_TXNS` and `_BATCH`; the default run is small.
#[tokio::test]
async fn concurrent_writers_and_backups_stay_below_the_busy_threshold() -> Result<()> {
    let writers: u32 = env_or("PROMETHEUS_CONTENTION_WRITERS", 4);
    let dir = tempfile::tempdir_in(
        std::env::var_os("PROMETHEUS_CONTENTION_DIR")
            .unwrap_or(std::env::temp_dir().into_os_string()),
    )?;
    let path = dir.path().join("live.sqlite");
    let pool = open_local(&path).await?;
    seed(&pool).await?;
    let started = Instant::now();
    let mut children = Vec::new();
    for _ in 0..writers {
        children.push(
            Command::new(std::env::current_exe()?)
                .args(["--exact", "contention_child", "--test-threads=1"])
                .env(CHILD_ENV, &path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
    }
    let mut backups = 0u32;
    while children
        .iter_mut()
        .any(|child| matches!(child.try_wait(), Ok(None)))
    {
        let backup = dir.path().join(format!("backup-{backups}.sqlite"));
        create_backup(&pool, &backup, storage::unix_time_seconds).await?;
        std::fs::remove_file(&backup)?;
        std::fs::remove_file(storage::manifest_path(&backup))?;
        backups += 1;
    }
    for child in &mut children {
        assert!(child.wait()?.success());
    }
    let report = contention_report(&pool, storage::unix_time_seconds()?, 1).await?;
    let txns: u64 = env_or("PROMETHEUS_CONTENTION_TXNS", 25);
    println!(
        "{}",
        serde_json::json!({
            "writers": writers,
            "transactions": report.writes,
            "counted_of": u64::from(writers) * env_or::<u64>("PROMETHEUS_CONTENTION_TXNS", 25),
            "busy": report.busy,
            "failed": report.failed,
            "busy_bps": report.busy_bps,
            "backups_during_load": backups,
            "elapsed_s": started.elapsed().as_secs_f64(),
        })
    );
    // Nearly every outcome is counted, and SQLITE_BUSY stays below the ADR 0002 threshold.
    let total = u64::from(writers) * txns;
    assert!(
        (report.writes + report.failed) * 100 >= total * 99,
        "{report:?}"
    );
    assert_eq!(report.failed, 0);
    assert!(
        !report.exceeds_threshold && report.busy_bps < 100,
        "{report:?}"
    );
    Ok(())
}
