//! Write outcome counters: the evidence for the `SQLITE_BUSY` criterion of ADR 0002.

use serde::Serialize;
use sqlx::SqlitePool;

use crate::StorageError;

const DAY: u64 = 86_400;
/// ADR 0002: open a migration ADR when more than 1% of writes end with `SQLITE_BUSY`.
const THRESHOLD_BPS: u64 = 100;
/// Below this many writes a rate says little; the report still shows it.
pub const MIN_SAMPLE_WRITES: u64 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteOutcome {
    Committed,
    /// Ended with `SQLITE_BUSY` after the busy timeout.
    Busy,
    Failed,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct OperationCounts {
    pub operation: String,
    pub committed: u64,
    pub busy: u64,
    pub failed: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContentionReport {
    pub days: u32,
    pub first_day: Option<u64>,
    /// Committed plus busy: writes that competed for the lock.
    pub writes: u64,
    pub busy: u64,
    pub failed: u64,
    /// Busy writes per 10 000.
    pub busy_bps: u64,
    /// The window holds `days` full days of counters and at least `MIN_SAMPLE_WRITES` writes.
    pub sufficient: bool,
    /// `busy_bps` is above 1% on a sufficient sample: the ADR 0002 condition.
    pub exceeds_threshold: bool,
    pub operations: Vec<OperationCounts>,
}

/// True when the error, or any error it wraps, is SQLite `SQLITE_BUSY` (any extended code).
pub fn is_busy_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(storage) = error.downcast_ref::<StorageError>() {
            if storage.is_busy() {
                return true;
            }
        }
        if let Some(sqlx) = error.downcast_ref::<sqlx::Error>() {
            if sqlx_busy(sqlx) {
                return true;
            }
        }
        current = error.source();
    }
    false
}

fn sqlx_busy(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(database) => database
            .code()
            .and_then(|code| code.parse::<i64>().ok())
            .is_some_and(|code| code & 0xff == 5),
        _ => false,
    }
}

impl StorageError {
    pub fn is_busy(&self) -> bool {
        match self {
            Self::Sqlite(error) => sqlx_busy(error),
            Self::Migration(sqlx::migrate::MigrateError::Execute(error))
            | Self::Migration(sqlx::migrate::MigrateError::ExecuteMigration(error, _)) => {
                sqlx_busy(error)
            }
            _ => false,
        }
    }
}

fn valid_operation(operation: &str) -> bool {
    (1..=64).contains(&operation.len())
        && operation
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub async fn record_write_outcome(
    pool: &SqlitePool,
    operation: &str,
    outcome: WriteOutcome,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<(), StorageError> {
    if !valid_operation(operation) {
        return Err(StorageError::Metadata);
    }
    let (committed, busy, failed) = match outcome {
        WriteOutcome::Committed => (1, 0, 0),
        WriteOutcome::Busy => (0, 1, 0),
        WriteOutcome::Failed => (0, 0, 1),
    };
    let day = i64::try_from(clock()? / DAY)?;
    sqlx::query(
        "INSERT INTO write_outcomes (day, operation, committed, busy, failed)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (day, operation) DO UPDATE SET
            committed = committed + excluded.committed,
            busy = busy + excluded.busy,
            failed = failed + excluded.failed",
    )
    .bind(day)
    .bind(operation)
    .bind(committed)
    .bind(busy)
    .bind(failed)
    .execute(pool)
    .await?;
    Ok(())
}

/// Counters for the `days` days ending with the day of `now`.
pub async fn contention_report(
    pool: &SqlitePool,
    now: u64,
    days: u32,
) -> Result<ContentionReport, StorageError> {
    let today = now / DAY;
    let since = today.saturating_sub(u64::from(days.max(1)) - 1);
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT operation, sum(committed), sum(busy), sum(failed) FROM write_outcomes
         WHERE day BETWEEN ?1 AND ?2 GROUP BY operation ORDER BY operation",
    )
    .bind(i64::try_from(since)?)
    .bind(i64::try_from(today)?)
    .fetch_all(pool)
    .await?;
    let first_day: Option<i64> = sqlx::query_scalar("SELECT min(day) FROM write_outcomes")
        .fetch_one(pool)
        .await?;
    let first_day = first_day.map(u64::try_from).transpose()?;
    let mut operations = Vec::with_capacity(rows.len());
    for (operation, committed, busy, failed) in rows {
        operations.push(OperationCounts {
            operation,
            committed: u64::try_from(committed)?,
            busy: u64::try_from(busy)?,
            failed: u64::try_from(failed)?,
        });
    }
    let busy: u64 = operations.iter().map(|counts| counts.busy).sum();
    // Other failures (validation, constraints, I/O) are reported but kept out of the rate:
    // many never reach the write lock, and counting them would dilute it.
    let writes: u64 = operations
        .iter()
        .map(|counts| counts.committed + counts.busy)
        .sum();
    let failed: u64 = operations.iter().map(|counts| counts.failed).sum();
    let busy_bps = (busy * 10_000).checked_div(writes).unwrap_or(0);
    let sufficient = writes >= MIN_SAMPLE_WRITES && first_day.is_some_and(|first| first <= since);
    Ok(ContentionReport {
        days: days.max(1),
        first_day,
        writes,
        busy,
        failed,
        busy_bps,
        sufficient,
        // Strictly above 1%, compared without rounding.
        exceeds_threshold: sufficient && busy * 10_000 > THRESHOLD_BPS * writes,
        operations,
    })
}
