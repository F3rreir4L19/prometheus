//! SQLite metadata and append-only audit. Database files must be on a local filesystem.

mod approvals;
mod backup;
mod calibration;
mod clusters;
mod contention;
mod findings;
mod metrics;
mod passive;
mod passive_admission;
mod publication;
mod reports;
mod triage;
mod web;

pub use approvals::{
    consume_approval, issue_approval, ApprovalTicket, Confirmation, ConfirmationError,
    ConsumedApproval, IssueApproval, ReviewerAllowlist, MAX_APPROVAL_TTL_SECONDS,
};
pub use backup::{
    check_history, create_backup, manifest_path, read_manifest, restore_backup, verify_backup,
    BackupFault, BackupManifest, HistoryReport, MigrationEntry, RestoreReport, TableDigest,
    BACKUP_FORMAT,
};
pub use calibration::{
    calibration_report, record_disposition, record_verdict, AnalyzerCalibration, CalibrationFault,
    CalibrationReport, Disposition, DispositionRow, Rate, RecordedDisposition, RecordedVerdict,
    Verdict, MIN_CALIBRATION_SAMPLE,
};
pub use clusters::{
    rebuild_dom_clusters, split_dom_membership, ClusterReport, DOM_CLUSTER_RADIUS,
    DOM_CLUSTER_VERSION,
};
pub use contention::{
    contention_report, is_busy_error, record_write_outcome, ContentionReport, OperationCounts,
    WriteOutcome, MIN_SAMPLE_WRITES,
};
pub use findings::{
    advance_candidate, attach_evidence, correlate_candidate, needs_approval, open_candidate,
    plan_transition, state_label, AttachedEvidence, CandidateInput, CandidateTransition,
    CorrelationReport, Corroboration, EvidenceInput, FindingFault, OpenedCandidate,
    Reproducibility, SourceEvidence, TransitionRecord, MIN_INDEPENDENT_SOURCES,
};
pub use metrics::{
    dashboard_metrics, ApprovalCounts, CollectorMetrics, DashboardMetrics, DatabaseMetrics,
    ModelSpend, ProgramMetrics, StateCount, MAX_WINDOW_DAYS,
};
pub use passive::{
    last_collector_observed_at, record_collector_run, record_passive_run, replay_collector_run,
    LiveRunAudit, LiveRunProvenance, LiveRunReplay, LiveTool, PassiveRunInput, PassiveRunResult,
    MAX_INVENTORY_DOMAINS,
};
pub use passive_admission::{
    admit_passive_collection, defer_passive_provider, finish_passive_dispatch, PassiveRateTime,
};
pub use publication::publish_reviewed_scope;
pub use reports::{
    load_report, save_report_draft, CitedEvidence, ClaimSection, DraftClaim, ReportDraft,
    ReportFault, ReportView, SavedDraft, MAX_CLAIMS, MAX_CLAIM_CHARS, MAX_CLAIM_EVIDENCE,
    MAX_TITLE_CHARS,
};
pub use triage::{triage_candidate, HoldReason, TriageConfig, TriageOutcome};
pub use web::{record_web_run, WebRunAudit, WebRunInput, MAX_WEB_ENDPOINTS};

use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use domain::{AuditEvent, Decision, ProgramId, ScopeSnapshotId};
use sqlx::{
    migrate::Migrator,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
    SqlitePool,
};
use thiserror::Error;

static MIGRATOR: Migrator = sqlx::migrate!();

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error")]
    Sqlite(#[from] sqlx::Error),
    #[error("SQLite migration error")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("timestamp outside SQLite integer range")]
    InvalidTime(#[from] std::num::TryFromIntError),
    #[error("clock is outside the supported Unix range")]
    Clock(#[from] std::time::SystemTimeError),
    #[error("could not create the database file")]
    CreateDatabase(#[source] std::io::Error),
    #[error("file-backed SQLite requires WAL mode")]
    WalUnavailable,
    #[error("scope revision is inactive or does not match the published document")]
    InactiveScope,
    #[error("scope revision does not supersede the current head")]
    RevisionConflict,
    #[error("program ID is already bound to another platform or external program")]
    ProgramMismatch,
    #[error("scope revision ID already has different contents")]
    RevisionCollision,
    #[error("invalid passive inventory timestamp")]
    InvalidObservationTime,
    #[error("passive inventory run key is invalid")]
    InvalidRunKey,
    #[error("passive inventory run key already has different contents")]
    RunCollision,
    #[error("passive inventory timestamps must increase for each program and collector")]
    NonMonotonicRun,
    #[error("passive inventory contains a malformed or unauthorized domain")]
    UnauthorizedDomain,
    #[error("passive inventory exceeds the domain limit")]
    InventoryLimit,
    #[error("passive inventory exceeds the per-run delta limit")]
    DeltaLimit,
    #[error("passive provider admission is rate limited")]
    PassiveRateLimited,
    #[error("web inventory contains a malformed or unauthorized endpoint")]
    UnauthorizedEndpoint,
    #[error("reviewer identifier is invalid")]
    InvalidReviewer,
    #[error("observation has no live membership in that cluster")]
    NoLiveMembership,
    #[error("approval request is invalid or its review does not exist")]
    InvalidApproval,
    #[error("invalid live collector provenance")]
    InvalidCollector,
    #[error("could not encode or decode storage metadata")]
    Metadata,
    #[error("backup or restore target already exists")]
    BackupTargetExists,
    #[error("backup paths must be valid UTF-8 file names")]
    BackupPath,
    #[error("backup file I/O failed")]
    Io(#[from] std::io::Error),
    #[error("backup failed verification: {0:?}")]
    InvalidBackup(BackupFault),
    #[error("finding operation refused: {0:?}")]
    Finding(FindingFault),
    #[error("report draft refused: {0:?}")]
    Report(ReportFault),
    #[error("calibration record refused: {0:?}")]
    Calibration(CalibrationFault),
    #[error("metrics window must be 1 to 365 days")]
    InvalidWindow,
}

impl From<serde_json::Error> for StorageError {
    fn from(_: serde_json::Error) -> Self {
        Self::Metadata
    }
}

pub fn unix_time_seconds() -> Result<u64, StorageError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub fn unix_time_millis() -> Result<u64, StorageError> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn stable_id(label: &str, fields: &[&str]) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"prometheus-storage-v1\0");
    for field in std::iter::once(&label).chain(fields) {
        hash.update(&(field.len() as u64).to_le_bytes());
        hash.update(field.as_bytes());
    }
    hash.finalize().to_hex().to_string()
}

pub async fn open_local(path: &Path) -> Result<SqlitePool, StorageError> {
    create_private(path)?;
    let options = options()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Full);
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await?;
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StorageError::WalUnavailable);
    }
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// Create a missing database file readable by its owner only, whatever the caller's umask. SQLite
/// gives the `-wal` and `-shm` files the database file's permissions.
fn create_private(path: &Path) -> Result<(), StorageError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(StorageError::CreateDatabase(error)),
    }
}

pub async fn open_in_memory() -> Result<SqlitePool, StorageError> {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options().in_memory(true))
        .await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

fn options() -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5))
        .pragma("recursive_triggers", "ON")
}

pub async fn active_snapshot_id(
    pool: &SqlitePool,
    program: &ProgramId,
    now: u64,
) -> Result<Option<ScopeSnapshotId>, StorageError> {
    let id: Option<String> = sqlx::query_scalar(
        "SELECT s.id FROM program_scope_heads h JOIN scope_snapshots s
         ON s.id = h.scope_snapshot_id
         WHERE h.program_id = ?1 AND s.valid_from <= ?2 AND ?2 < s.expires_at",
    )
    .bind(&program.0)
    .bind(i64::try_from(now)?)
    .fetch_optional(pool)
    .await?;
    Ok(id.map(ScopeSnapshotId))
}

pub async fn append_audit(pool: &SqlitePool, event: &AuditEvent) -> Result<(), StorageError> {
    let decision = match event.decision {
        Decision::Allow => "ALLOW",
        Decision::Deny => "DENY",
        Decision::Unknown => "UNKNOWN",
    };
    sqlx::query(
        "INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&event.id.0)
    .bind(&event.scope_snapshot_id.0)
    .bind(i64::try_from(event.occurred_at)?)
    .bind(&event.event_type)
    .bind(decision)
    .execute(pool)
    .await?;
    Ok(())
}
