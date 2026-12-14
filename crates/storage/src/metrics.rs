//! Aggregated, read-only metrics for the operator dashboard (ADR 0014, M7c). Every figure is a
//! count, a time or an amount: no host, URL, claim text or evidence content leaves the database
//! through here, so the dashboard can be opened away from the worker.

use serde::Serialize;
use sqlx::SqlitePool;

use crate::{
    calibration::{analyzer_calibration, AnalyzerCalibration},
    findings::parse_state,
    StorageError,
};
use domain::TriageState;

pub const MAX_WINDOW_DAYS: u32 = 365;
const DAY: i64 = 86_400;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct StateCount {
    pub state: String,
    pub count: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ProgramMetrics {
    pub program_id: String,
    /// The published head is valid now.
    pub scope_active: bool,
    pub scope_expires_at: Option<u64>,
    pub assets: u64,
    pub observations_in_window: u64,
    pub candidates: u64,
    /// Candidates citing at least two independent sources.
    pub corroborated: u64,
    /// Open candidate counts in triage order, every state listed. Candidates a reviewer judged
    /// invalid are closed and counted in `closed_invalid` instead.
    pub states: Vec<StateCount>,
    pub closed_invalid: u64,
    pub review_backlog: u64,
    /// How long the oldest candidate has waited in `human_review_required`.
    pub oldest_review_wait_seconds: Option<u64>,
    pub drafts: u64,
    pub awaiting_submission_approval: u64,
    pub approved_for_submission: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CollectorMetrics {
    pub collector: String,
    pub last_observed_at: Option<u64>,
    pub runs_in_window: u64,
    pub complete_runs_in_window: u64,
    pub observations_in_window: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ApprovalCounts {
    pub pending: u64,
    pub consumed: u64,
    pub expired: u64,
    pub rejected: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ModelSpend {
    pub currency: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_microunits: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct DatabaseMetrics {
    pub bytes: u64,
    pub free_bytes: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct DashboardMetrics {
    pub generated_at: u64,
    pub window_days: u32,
    pub window_start: u64,
    pub programs: Vec<ProgramMetrics>,
    pub collectors: Vec<CollectorMetrics>,
    pub approvals: ApprovalCounts,
    /// Model calls in the window, per currency. Calls without a currency are listed under "".
    pub model_spend: Vec<ModelSpend>,
    pub database: DatabaseMetrics,
    /// Every analyzer compared with the human verdicts, all time (ADR 0015).
    pub calibration: Vec<AnalyzerCalibration>,
}

const STATES: [TriageState; 7] = [
    TriageState::Candidate,
    TriageState::EvidenceComplete,
    TriageState::HumanReviewRequired,
    TriageState::ApprovedForValidation,
    TriageState::HumanValidated,
    TriageState::ReportReady,
    TriageState::HumanApprovedForSubmission,
];

fn count(value: i64) -> Result<u64, StorageError> {
    Ok(u64::try_from(value)?)
}

/// Collect the dashboard figures at `now` over the last `window_days` days.
pub async fn dashboard_metrics(
    pool: &SqlitePool,
    now: u64,
    window_days: u32,
) -> Result<DashboardMetrics, StorageError> {
    if !(1..=MAX_WINDOW_DAYS).contains(&window_days) {
        return Err(StorageError::InvalidWindow);
    }
    let now_sql = i64::try_from(now)?;
    let since = now_sql.saturating_sub(i64::from(window_days) * DAY).max(0);
    // One read transaction, so every figure comes from the same snapshot of the database.
    let mut tx = pool.begin().await?;

    let program_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM programs ORDER BY id")
        .fetch_all(&mut *tx)
        .await?;
    let mut programs = Vec::with_capacity(program_ids.len());
    for program_id in program_ids {
        let head: Option<(i64, i64)> = sqlx::query_as(
            "SELECT s.valid_from, s.expires_at FROM program_scope_heads h
             JOIN scope_snapshots s ON s.id = h.scope_snapshot_id WHERE h.program_id = ?",
        )
        .bind(&program_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (assets, observations, candidates, drafts): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT
                 (SELECT COUNT(*) FROM assets WHERE program_id = ?1),
                 (SELECT COUNT(*) FROM observations
                  WHERE program_id = ?1 AND observed_at >= ?2 AND observed_at <= ?3),
                 (SELECT COUNT(*) FROM candidate_findings WHERE program_id = ?1),
                 (SELECT COUNT(*) FROM report_drafts d
                  JOIN candidate_findings c ON c.id = d.candidate_id WHERE c.program_id = ?1)",
        )
        .bind(&program_id)
        .bind(since)
        .bind(now_sql)
        .fetch_one(&mut *tx)
        .await?;
        let corroborated: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM candidate_findings c WHERE c.program_id = ?
                 AND (SELECT COUNT(DISTINCT e.provenance) FROM evidences e
                      WHERE e.candidate_id = c.id) >= 2",
        )
        .bind(&program_id)
        .fetch_one(&mut *tx)
        .await?;
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT state, COUNT(*) FROM candidate_findings c
             WHERE program_id = ? AND NOT EXISTS (
                 SELECT 1 FROM human_verdicts v
                 WHERE v.candidate_id = c.id AND v.verdict = 'invalid'
             )
             GROUP BY state",
        )
        .bind(&program_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut by_state = Vec::with_capacity(rows.len());
        for (state, total) in rows {
            by_state.push((parse_state(&state)?, count(total)?));
        }
        let of = |state: TriageState| {
            by_state
                .iter()
                .find(|(found, _)| *found == state)
                .map_or(0, |(_, total)| *total)
        };
        let states = STATES
            .iter()
            .map(|state| StateCount {
                state: crate::findings::state_label(*state).to_owned(),
                count: of(*state),
            })
            .collect();
        let oldest_wait: Option<i64> = sqlx::query_scalar(
            "SELECT ?2 - MIN(t.transitioned_at) FROM candidate_transitions t
             JOIN candidate_findings c ON c.id = t.candidate_id
             WHERE c.program_id = ?1 AND c.state = 'human_review_required'
                 AND t.to_state = 'human_review_required'
                 AND NOT EXISTS (
                     SELECT 1 FROM human_verdicts v
                     WHERE v.candidate_id = c.id AND v.verdict = 'invalid'
                 )",
        )
        .bind(&program_id)
        .bind(now_sql)
        .fetch_one(&mut *tx)
        .await?;
        let closed_invalid: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM human_verdicts WHERE program_id = ? AND verdict = 'invalid'",
        )
        .bind(&program_id)
        .fetch_one(&mut *tx)
        .await?;
        programs.push(ProgramMetrics {
            closed_invalid: count(closed_invalid)?,
            scope_active: head.is_some_and(|(from, until)| (from..until).contains(&now_sql)),
            scope_expires_at: head.map(|(_, until)| count(until)).transpose()?,
            assets: count(assets)?,
            observations_in_window: count(observations)?,
            candidates: count(candidates)?,
            corroborated: count(corroborated)?,
            review_backlog: of(TriageState::HumanReviewRequired),
            oldest_review_wait_seconds: oldest_wait.map(|wait| count(wait.max(0))).transpose()?,
            drafts: count(drafts)?,
            awaiting_submission_approval: of(TriageState::ReportReady),
            approved_for_submission: of(TriageState::HumanApprovedForSubmission),
            states,
            program_id,
        });
    }

    let collector_rows: Vec<(String, Option<i64>, i64, i64, i64)> = sqlx::query_as(
        "WITH names AS (SELECT DISTINCT collector FROM observations
                        UNION SELECT DISTINCT collector FROM passive_runs)
         SELECT n.collector,
                (SELECT MAX(observed_at) FROM observations WHERE collector = n.collector),
                (SELECT COUNT(*) FROM passive_runs
                 WHERE collector = n.collector AND observed_at >= ?1 AND observed_at <= ?2),
                (SELECT COUNT(*) FROM passive_runs
                 WHERE collector = n.collector AND observed_at >= ?1 AND observed_at <= ?2
                     AND completeness = 'complete'),
                (SELECT COUNT(*) FROM observations
                 WHERE collector = n.collector AND observed_at >= ?1 AND observed_at <= ?2)
         FROM names n ORDER BY n.collector",
    )
    .bind(since)
    .bind(now_sql)
    .fetch_all(&mut *tx)
    .await?;
    let collectors = collector_rows
        .into_iter()
        .map(|(collector, last, runs, complete, observations)| {
            Ok(CollectorMetrics {
                collector,
                last_observed_at: last.map(count).transpose()?,
                runs_in_window: count(runs)?,
                complete_runs_in_window: count(complete)?,
                observations_in_window: count(observations)?,
            })
        })
        .collect::<Result<Vec<_>, StorageError>>()?;

    let (pending, consumed, expired, rejected): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT
             COUNT(*) FILTER (WHERE state = 'pending' AND expires_at > ?1),
             COUNT(*) FILTER (WHERE state = 'consumed'),
             COUNT(*) FILTER (WHERE state = 'expired' OR (state = 'pending' AND expires_at <= ?1)),
             COUNT(*) FILTER (WHERE state = 'rejected')
         FROM approvals",
    )
    .bind(now_sql)
    .fetch_one(&mut *tx)
    .await?;

    let spend_rows: Vec<(String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT COALESCE(currency, ''), COUNT(*), COALESCE(SUM(input_tokens), 0),
                COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cost_microunits), 0)
         FROM llm_calls WHERE created_at >= ? AND created_at <= ?
         GROUP BY COALESCE(currency, '') ORDER BY 1",
    )
    .bind(since)
    .bind(now_sql)
    .fetch_all(&mut *tx)
    .await?;
    let model_spend = spend_rows
        .into_iter()
        .map(|(currency, calls, input, output, cost)| {
            Ok(ModelSpend {
                currency,
                calls: count(calls)?,
                input_tokens: count(input)?,
                output_tokens: count(output)?,
                cost_microunits: count(cost)?,
            })
        })
        .collect::<Result<Vec<_>, StorageError>>()?;

    let (pages, free, page_size): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT page_count FROM pragma_page_count()),
                (SELECT freelist_count FROM pragma_freelist_count()),
                (SELECT page_size FROM pragma_page_size())",
    )
    .fetch_one(&mut *tx)
    .await?;
    let calibration = analyzer_calibration(&mut tx, None).await?;
    tx.commit().await?;

    Ok(DashboardMetrics {
        generated_at: now,
        window_days,
        window_start: count(since)?,
        programs,
        collectors,
        approvals: ApprovalCounts {
            pending: count(pending)?,
            consumed: count(consumed)?,
            expired: count(expired)?,
            rejected: count(rejected)?,
        },
        model_spend,
        database: DatabaseMetrics {
            bytes: count(pages.saturating_mul(page_size))?,
            free_bytes: count(free.saturating_mul(page_size))?,
        },
        calibration,
    })
}
