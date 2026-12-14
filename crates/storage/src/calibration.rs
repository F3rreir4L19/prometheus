//! Analysis calibration (ADR 0015, M7d). Each analyzer (rules or a model profile) records one
//! disposition per candidate before a person judges it; the reviewer records one closed verdict.
//! The report compares the two with counts only, so it names analyzers and never a target.

use std::collections::BTreeMap;

use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

use crate::{findings::identifier, stable_id, StorageError};

/// Judged candidates an analyzer needs before its rates mean much.
pub const MIN_CALIBRATION_SAMPLE: u64 = 30;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationFault {
    InvalidInput,
    UnknownCandidate,
    /// The analyzer already recorded a different disposition for the candidate.
    DispositionConflict,
    /// The candidate already has a different verdict.
    VerdictConflict,
    /// A person already judged or validated the candidate, so a disposition would be hindsight.
    AlreadyJudged,
    /// A valid verdict needs the approved `human_validated` step.
    NotValidated,
    /// A validated candidate cannot be judged invalid.
    AlreadyValidated,
}

/// The analysis outcomes, the same three the triage result schema allows (ADR 0008).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Dismiss,
    NeedsEvidence,
    NeedsHumanReview,
}

impl Disposition {
    pub const ALL: [Self; 3] = [Self::Dismiss, Self::NeedsEvidence, Self::NeedsHumanReview];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dismiss => "dismiss",
            Self::NeedsEvidence => "needs_evidence",
            Self::NeedsHumanReview => "needs_human_review",
        }
    }

    fn parse(label: &str) -> Result<Self, StorageError> {
        Self::ALL
            .into_iter()
            .find(|disposition| disposition.as_str() == label)
            .ok_or(StorageError::Metadata)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Valid,
    Invalid,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }

    fn parse(label: &str) -> Result<Self, StorageError> {
        [Self::Valid, Self::Invalid]
            .into_iter()
            .find(|verdict| verdict.as_str() == label)
            .ok_or(StorageError::Metadata)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecordedDisposition {
    pub disposition_id: String,
    pub candidate_id: String,
    pub analyzer: String,
    pub disposition: Disposition,
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecordedVerdict {
    pub candidate_id: String,
    pub verdict: Verdict,
    pub replayed: bool,
}

/// `hits` out of `of`. Kept as counts so a reader sees how small the sample is.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Rate {
    pub hits: u64,
    pub of: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct DispositionRow {
    pub disposition: String,
    pub valid: u64,
    pub invalid: u64,
    pub pending: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct AnalyzerCalibration {
    pub analyzer: String,
    pub recorded: u64,
    pub judged: u64,
    /// One row per disposition, in a fixed order, every disposition listed.
    pub matrix: Vec<DispositionRow>,
    /// Dismissed by the analysis, valid for the reviewer: the costly mistake.
    pub false_dismissals: u64,
    /// Dismiss matched invalid, and both other dispositions matched valid.
    pub agreement: Rate,
    /// Valid among judged candidates the analysis escalated to a person.
    pub escalation_precision: Rate,
    /// Invalid among judged candidates the analysis dismissed.
    pub dismissal_precision: Rate,
    pub sufficient_sample: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CalibrationReport {
    pub program_id: Option<String>,
    pub min_sample: u64,
    pub analyzers: Vec<AnalyzerCalibration>,
}

fn refuse<T>(fault: CalibrationFault) -> Result<T, StorageError> {
    Err(StorageError::Calibration(fault))
}

async fn candidate_program(
    connection: &mut SqliteConnection,
    candidate_id: &str,
) -> Result<String, StorageError> {
    let program: Option<String> =
        sqlx::query_scalar("SELECT program_id FROM candidate_findings WHERE id = ?")
            .bind(candidate_id)
            .fetch_optional(connection)
            .await?;
    match program {
        Some(program) => Ok(program),
        None => refuse(CalibrationFault::UnknownCandidate),
    }
}

async fn validated_at(
    connection: &mut SqliteConnection,
    candidate_id: &str,
) -> Result<Option<i64>, StorageError> {
    Ok(sqlx::query_scalar(
        "SELECT transitioned_at FROM candidate_transitions
         WHERE candidate_id = ? AND to_state = 'human_validated'",
    )
    .bind(candidate_id)
    .fetch_optional(connection)
    .await?)
}

/// Record what an analyzer concluded about a candidate, before any person judged it.
pub async fn record_disposition(
    pool: &SqlitePool,
    candidate_id: &str,
    analyzer: &str,
    disposition: Disposition,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<RecordedDisposition, StorageError> {
    if candidate_id.len() != 64 || !identifier(analyzer) {
        return refuse(CalibrationFault::InvalidInput);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = i64::try_from(clock()?)?;
    let program = candidate_program(&mut tx, candidate_id).await?;
    let disposition_id = stable_id("disposition", &[candidate_id, analyzer]);
    let recorded = RecordedDisposition {
        disposition_id: disposition_id.clone(),
        candidate_id: candidate_id.to_owned(),
        analyzer: analyzer.to_owned(),
        disposition,
        replayed: true,
    };
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT disposition FROM analysis_dispositions WHERE candidate_id = ? AND analyzer = ?",
    )
    .bind(candidate_id)
    .bind(analyzer)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(existing) = existing {
        if Disposition::parse(&existing)? != disposition {
            return refuse(CalibrationFault::DispositionConflict);
        }
        return Ok(recorded);
    }
    let judged: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM human_verdicts WHERE candidate_id = ?)")
            .bind(candidate_id)
            .fetch_one(&mut *tx)
            .await?;
    if judged || validated_at(&mut tx, candidate_id).await?.is_some() {
        return refuse(CalibrationFault::AlreadyJudged);
    }
    sqlx::query(
        "INSERT INTO analysis_dispositions (
             id, program_id, candidate_id, analyzer, disposition, recorded_at
         ) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&disposition_id)
    .bind(&program)
    .bind(candidate_id)
    .bind(analyzer)
    .bind(disposition.as_str())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(RecordedDisposition {
        replayed: false,
        ..recorded
    })
}

/// Record the reviewer's final verdict on a candidate. An invalid verdict closes the candidate.
pub async fn record_verdict(
    pool: &SqlitePool,
    candidate_id: &str,
    reviewer_id: &str,
    verdict: Verdict,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<RecordedVerdict, StorageError> {
    if candidate_id.len() != 64 || !identifier(reviewer_id) {
        return refuse(CalibrationFault::InvalidInput);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = i64::try_from(clock()?)?;
    let program = candidate_program(&mut tx, candidate_id).await?;
    let existing: Option<(String, String)> =
        sqlx::query_as("SELECT verdict, reviewer_id FROM human_verdicts WHERE candidate_id = ?")
            .bind(candidate_id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some((existing, reviewer)) = existing {
        if Verdict::parse(&existing)? != verdict || reviewer != reviewer_id {
            return refuse(CalibrationFault::VerdictConflict);
        }
        return Ok(RecordedVerdict {
            candidate_id: candidate_id.to_owned(),
            verdict,
            replayed: true,
        });
    }
    match (verdict, validated_at(&mut tx, candidate_id).await?) {
        (Verdict::Valid, None) => return refuse(CalibrationFault::NotValidated),
        (Verdict::Valid, Some(at)) if at > now => return refuse(CalibrationFault::NotValidated),
        (Verdict::Invalid, Some(_)) => return refuse(CalibrationFault::AlreadyValidated),
        _ => {}
    }
    sqlx::query(
        "INSERT INTO human_verdicts (candidate_id, program_id, reviewer_id, verdict, decided_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(candidate_id)
    .bind(&program)
    .bind(reviewer_id)
    .bind(verdict.as_str())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(RecordedVerdict {
        candidate_id: candidate_id.to_owned(),
        verdict,
        replayed: false,
    })
}

fn ratio(hits: u64, of: u64) -> Rate {
    Rate { hits, of }
}

pub(crate) async fn analyzer_calibration(
    connection: &mut SqliteConnection,
    program_id: Option<&str>,
) -> Result<Vec<AnalyzerCalibration>, StorageError> {
    let rows: Vec<(String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT d.analyzer, d.disposition, v.verdict, COUNT(*)
         FROM analysis_dispositions d
         LEFT JOIN human_verdicts v ON v.candidate_id = d.candidate_id
         WHERE ?1 IS NULL OR d.program_id = ?1
         GROUP BY d.analyzer, d.disposition, v.verdict",
    )
    .bind(program_id)
    .fetch_all(connection)
    .await?;
    // analyzer -> disposition -> (valid, invalid, pending)
    let mut tally: BTreeMap<String, BTreeMap<Disposition, [u64; 3]>> = BTreeMap::new();
    for (analyzer, disposition, verdict, count) in rows {
        let slot = match verdict.as_deref().map(Verdict::parse).transpose()? {
            Some(Verdict::Valid) => 0,
            Some(Verdict::Invalid) => 1,
            None => 2,
        };
        tally
            .entry(analyzer)
            .or_default()
            .entry(Disposition::parse(&disposition)?)
            .or_default()[slot] += u64::try_from(count)?;
    }
    Ok(tally
        .into_iter()
        .map(|(analyzer, cells)| {
            let cell = |disposition| cells.get(&disposition).copied().unwrap_or_default();
            let [dismiss_valid, dismiss_invalid, _] = cell(Disposition::Dismiss);
            let [evidence_valid, _, _] = cell(Disposition::NeedsEvidence);
            let [review_valid, review_invalid, _] = cell(Disposition::NeedsHumanReview);
            let matrix: Vec<DispositionRow> = Disposition::ALL
                .into_iter()
                .map(|disposition| {
                    let [valid, invalid, pending] = cell(disposition);
                    DispositionRow {
                        disposition: disposition.as_str().to_owned(),
                        valid,
                        invalid,
                        pending,
                    }
                })
                .collect();
            let recorded = matrix
                .iter()
                .map(|row| row.valid + row.invalid + row.pending)
                .sum();
            let judged = matrix.iter().map(|row| row.valid + row.invalid).sum();
            AnalyzerCalibration {
                analyzer,
                recorded,
                judged,
                matrix,
                false_dismissals: dismiss_valid,
                agreement: ratio(dismiss_invalid + evidence_valid + review_valid, judged),
                escalation_precision: ratio(review_valid, review_valid + review_invalid),
                dismissal_precision: ratio(dismiss_invalid, dismiss_valid + dismiss_invalid),
                sufficient_sample: judged >= MIN_CALIBRATION_SAMPLE,
            }
        })
        .collect())
}

/// Compare every analyzer's dispositions with the human verdicts, for one program or all.
pub async fn calibration_report(
    pool: &SqlitePool,
    program_id: Option<&str>,
) -> Result<CalibrationReport, StorageError> {
    if program_id.is_some_and(|program| !scope_engine::valid_id(program)) {
        return refuse(CalibrationFault::InvalidInput);
    }
    let mut connection = pool.acquire().await?;
    Ok(CalibrationReport {
        program_id: program_id.map(str::to_owned),
        min_sample: MIN_CALIBRATION_SAMPLE,
        analyzers: analyzer_calibration(&mut connection, program_id).await?,
    })
}
