//! `db backup | verify | restore | drill`: online backups and timed restore drills.

use std::{
    fmt::Display,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use serde::Serialize;
use sqlx::SqlitePool;
use storage::{
    check_history, contention_report, create_backup, is_busy_error, manifest_path, open_local,
    read_manifest, record_write_outcome, restore_backup, unix_time_seconds, verify_backup,
    BackupManifest, HistoryReport, WriteOutcome,
};

#[derive(Args)]
pub struct DbArgs {
    #[command(subcommand)]
    command: DbCommand,
}

#[derive(Subcommand)]
enum DbCommand {
    /// Take an online snapshot of the database into a backup directory.
    Backup {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Check a backup file against its manifest.
    Verify {
        #[arg(long)]
        backup: PathBuf,
    },
    /// Restore a verified backup to a path that does not exist yet.
    Restore {
        #[arg(long)]
        backup: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Restore the newest backup into a scratch directory and measure RPO and RTO.
    Drill {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        backups: PathBuf,
        #[arg(long, default_value_t = 24 * 3600)]
        rpo_seconds: u64,
        #[arg(long, default_value_t = 30 * 60)]
        rto_seconds: u64,
    },
    /// Report write outcomes and fail when SQLITE_BUSY passes the ADR 0002 threshold.
    Contention {
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value_t = 7)]
        days: u32,
    },
}

#[derive(Serialize)]
struct BackupSummary<'a> {
    backup: &'a Path,
    created_at: u64,
    file_bytes: u64,
    file_blake3: &'a str,
    tables: usize,
    rows: u64,
}

impl<'a> BackupSummary<'a> {
    fn new(backup: &'a Path, manifest: &'a BackupManifest) -> Self {
        Self {
            backup,
            created_at: manifest.created_at,
            file_bytes: manifest.file_bytes,
            file_blake3: &manifest.file_blake3,
            tables: manifest.tables.len(),
            rows: manifest.rows(),
        }
    }
}

#[derive(Serialize)]
struct DrillReport<'a> {
    #[serde(flatten)]
    backup: BackupSummary<'a>,
    rpo_seconds: u64,
    rpo_ok: bool,
    rto_ms: u64,
    rto_ok: bool,
    history: HistoryReport,
    ok: bool,
}

pub async fn run(args: DbArgs) -> Result<()> {
    match args.command {
        DbCommand::Backup { db, out } => {
            let backup = backup(&db, &out).await?;
            let manifest = read_manifest(&backup)?;
            print(&BackupSummary::new(&backup, &manifest))
        }
        DbCommand::Verify { backup } => {
            let manifest = read_manifest(&backup).context("could not read the manifest")?;
            verify_backup(&backup, &manifest)
                .await
                .context("backup failed verification")?;
            print(&BackupSummary::new(&backup, &manifest))
        }
        DbCommand::Restore { backup, to } => {
            let manifest = read_manifest(&backup).context("could not read the manifest")?;
            let report = restore_backup(&backup, &manifest, &to)
                .await
                .context("restore refused")?;
            print(&report)
        }
        DbCommand::Drill {
            db,
            backups,
            rpo_seconds,
            rto_seconds,
        } => drill(&db, &backups, rpo_seconds, rto_seconds).await,
        DbCommand::Contention { db, days } => {
            if !db.is_file() {
                bail!("database does not exist");
            }
            let pool = open_local(&db)
                .await
                .context("could not open the database")?;
            let report = contention_report(&pool, unix_time_seconds()?, days).await?;
            pool.close().await;
            print(&report)?;
            if report.exceeds_threshold {
                bail!("SQLITE_BUSY above 1% of writes: ADR 0002 asks for a migration ADR");
            }
            Ok(())
        }
    }
}

/// Count the outcome of a write command. Counting never changes the command's own result.
/// Marks an error raised after the command's database writes committed, such
/// as a failed notification, so the write is still counted as committed.
#[derive(Debug)]
pub struct AfterCommit;

impl std::fmt::Display for AfterCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the database write had already committed")
    }
}

/// Tags any error in `result` as raised after the writes committed.
pub fn after_commit<T>(result: Result<T>) -> Result<T> {
    result.context(AfterCommit)
}

fn classify<T>(result: &Result<T>) -> WriteOutcome {
    match result {
        Ok(_) => WriteOutcome::Committed,
        Err(error) if error.downcast_ref::<AfterCommit>().is_some() => WriteOutcome::Committed,
        Err(error) if error.chain().any(is_busy_error) => WriteOutcome::Busy,
        Err(_) => WriteOutcome::Failed,
    }
}

pub async fn track<T>(db: Option<&Path>, operation: &str, result: Result<T>) -> Result<T> {
    let Some(db) = db.filter(|db| db.is_file()) else {
        return result;
    };
    let outcome = classify(&result);
    let mut recorded = false;
    for _ in 0..3 {
        if let Ok(pool) = open_local(db).await {
            recorded = record_write_outcome(&pool, operation, outcome, unix_time_seconds)
                .await
                .is_ok();
            pool.close().await;
        }
        if recorded {
            break;
        }
    }
    if !recorded {
        eprintln!("write outcome not recorded: {operation}");
    }
    result
}

/// Count a write made through a pool that is already open, such as the review server's. The
/// result is only read, so a counter failure never changes what the caller returns.
pub async fn track_on<T>(pool: &SqlitePool, operation: &str, result: &Result<T>) {
    let outcome = classify(result);
    for _ in 0..3 {
        if record_write_outcome(pool, operation, outcome, unix_time_seconds)
            .await
            .is_ok()
        {
            return;
        }
    }
    eprintln!("write outcome not recorded: {operation}");
}

async fn backup(db: &Path, out: &Path) -> Result<PathBuf> {
    if !db.is_file() {
        bail!("database does not exist");
    }
    let pool = open_local(db)
        .await
        .context("could not open the database")?;
    let now = unix_time_seconds()?;
    let backup = out.join(format!("prometheus-{now}.sqlite"));
    create_backup(&pool, &backup, unix_time_seconds)
        .await
        .context("backup failed")?;
    pool.close().await;
    Ok(backup)
}

/// The newest backup with a readable manifest. Unreadable manifests are skipped, not trusted.
fn newest(backups: &Path) -> Result<(PathBuf, BackupManifest)> {
    let mut newest: Option<(PathBuf, BackupManifest)> = None;
    for entry in fs::read_dir(backups).context("could not list backups")? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(backup) = name.strip_suffix(".manifest.json") else {
            continue;
        };
        let backup = backups.join(backup);
        if manifest_path(&backup) != path {
            continue;
        }
        let Ok(manifest) = read_manifest(&backup) else {
            continue;
        };
        if newest
            .as_ref()
            .is_none_or(|(_, current)| manifest.created_at > current.created_at)
        {
            newest = Some((backup, manifest));
        }
    }
    newest.context("no backup with a readable manifest")
}

async fn drill(db: &Path, backups: &Path, rpo_limit: u64, rto_limit: u64) -> Result<()> {
    let (backup, manifest) = newest(backups)?;
    let rpo_seconds = unix_time_seconds()?.saturating_sub(manifest.created_at);
    let scratch = backups.join(format!(
        ".drill-{}-{}",
        std::process::id(),
        unix_time_seconds()?
    ));
    fs::create_dir(&scratch).context("could not create the drill directory")?;
    let started = Instant::now();
    let result = async {
        let restored = scratch.join("restored.sqlite");
        restore_backup(&backup, &manifest, &restored)
            .await
            .context("restore refused")?;
        let history = check_history(db, &restored)
            .await
            .context("history check failed")?;
        // Open as the worker would: WAL, pending migrations, triggers.
        open_local(&restored)
            .await
            .context("restored database does not open")?
            .close()
            .await;
        anyhow::Ok(history)
    }
    .await;
    let rto_ms = u64::try_from(started.elapsed().as_millis())?;
    fs::remove_dir_all(&scratch).context("could not remove the drill directory")?;
    let history = result?;
    let rpo_ok = rpo_seconds <= rpo_limit;
    let rto_ok = rto_ms <= rto_limit.saturating_mul(1000);
    print(&DrillReport {
        backup: BackupSummary::new(&backup, &manifest),
        rpo_seconds,
        rpo_ok,
        rto_ms,
        rto_ok,
        history,
        ok: rpo_ok && rto_ok,
    })?;
    if !(rpo_ok && rto_ok) {
        bail!("drill exceeded the recovery objectives");
    }
    Ok(())
}

fn print(value: &impl Serialize) -> Result<()> {
    emit(serde_json::to_string(value)?)
}

/// Write text to stdout. Unlike `print!`, a closed or full stdout is an error, not a panic, so
/// the write counter still sees how the command ended.
pub fn emit_text(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

/// Write one line to stdout; see [`emit_text`].
pub fn emit(line: impl Display) -> Result<()> {
    emit_text(&format!("{line}\n"))
}

/// Write one line after a committed write: a failure here never counts as a failed write.
pub fn emit_committed(line: impl Display) -> Result<()> {
    after_commit(emit(line))
}
