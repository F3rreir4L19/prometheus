//! Candidate findings and the evidence behind them (ADR 0012, M7a). Evidence always cites a stored
//! observation and takes that observation's collector as its source, so independent sources are
//! distinct collectors and model output never counts as one. Each forward step is a recorded,
//! append-only transition. Human steps need a consumed approval for that exact transition.

use std::collections::BTreeMap;

use domain::TriageState;
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};

use crate::{publication::load_published_head, stable_id, StorageError};

/// Independent sources a candidate needs before its evidence counts as complete.
pub const MIN_INDEPENDENT_SOURCES: usize = 2;
const MAX_CORROBORATIONS: i64 = 50;

/// Why a finding operation was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingFault {
    InvalidInput,
    UnknownAsset,
    UnknownCandidate,
    UnknownObservation,
    /// The candidate is past the point where its evidence may still change.
    EvidenceFrozen,
    /// The evidence ID already exists with different contents.
    EvidenceCollision,
    NotAllowed,
    InsufficientSources,
    ApprovalRequired,
    /// Machine steps never take an approval.
    ApprovalNotAccepted,
    /// The approval is not consumed, belongs to another candidate or another transition.
    ApprovalMismatch,
    /// The approval's scope revision is not the valid, published head.
    StaleSnapshot,
    /// Report steps need the newest draft of the candidate, sealed (ADR 0013).
    ReportGate,
    /// A reviewer judged the candidate invalid, which closes it (ADR 0015).
    JudgedInvalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reproducibility {
    Deterministic,
    Intermittent,
    Unreproduced,
}

impl Reproducibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deterministic => "deterministic",
            Self::Intermittent => "intermittent",
            Self::Unreproduced => "unreproduced",
        }
    }
}

#[derive(Clone, Debug)]
pub struct CandidateInput<'a> {
    pub program_id: &'a str,
    pub asset_kind: &'a str,
    pub asset_key: &'a str,
    pub finding_type: &'a str,
    pub triage_version: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OpenedCandidate {
    pub candidate_id: String,
    pub asset_id: String,
    pub state: TriageState,
    /// The candidate already existed; nothing was written.
    pub replayed: bool,
}

#[derive(Clone, Debug)]
pub struct EvidenceInput<'a> {
    pub candidate_id: &'a str,
    pub observation_id: &'a str,
    pub kind: &'a str,
    /// `blake3:` and the hex digest of the redacted content.
    pub redacted_blob_ref: &'a str,
    pub reproducibility: Reproducibility,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttachedEvidence {
    pub evidence_id: String,
    /// The collector of the cited observation.
    pub source: String,
    pub replayed: bool,
}

/// The exact operation a reviewer approves: one step of one candidate over one evidence set.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CandidateTransition {
    pub candidate_id: String,
    pub from: TriageState,
    pub to: TriageState,
    pub evidence_digest: String,
    pub operation_hash: String,
    pub needs_approval: bool,
    /// The draft a report step was planned over.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SourceEvidence {
    pub collector: String,
    pub evidence_ids: Vec<String>,
    pub first_observed_at: u64,
    pub last_observed_at: u64,
}

/// An observation that could corroborate the candidate from a source it does not cite yet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Corroboration {
    pub observation_id: String,
    pub asset_id: String,
    pub collector: String,
    pub observed_at: u64,
    pub status: String,
    /// `same_asset`, or the relation type that links the asset to the candidate's asset.
    pub via: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TransitionRecord {
    pub from: TriageState,
    pub to: TriageState,
    pub approval_id: Option<String>,
    pub transitioned_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CorrelationReport {
    pub candidate_id: String,
    pub program_id: String,
    pub asset_id: String,
    pub finding_type: String,
    pub state: TriageState,
    pub independent_sources: usize,
    pub evidence_digest: String,
    pub sources: Vec<SourceEvidence>,
    pub corroborating: Vec<Corroboration>,
    pub transitions: Vec<TransitionRecord>,
}

fn refuse<T>(fault: FindingFault) -> Result<T, StorageError> {
    Err(StorageError::Finding(fault))
}

pub(crate) fn identifier(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

fn blob_ref(text: &str) -> bool {
    text.strip_prefix("blake3:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

pub fn state_label(state: TriageState) -> &'static str {
    match state {
        TriageState::Observed => "observed",
        TriageState::Candidate => "candidate",
        TriageState::EvidenceComplete => "evidence_complete",
        TriageState::HumanReviewRequired => "human_review_required",
        TriageState::ApprovedForValidation => "approved_for_validation",
        TriageState::HumanValidated => "human_validated",
        TriageState::ReportReady => "report_ready",
        TriageState::HumanApprovedForSubmission => "human_approved_for_submission",
    }
}

pub(crate) fn parse_state(label: &str) -> Result<TriageState, StorageError> {
    use TriageState::*;
    [
        Observed,
        Candidate,
        EvidenceComplete,
        HumanReviewRequired,
        ApprovedForValidation,
        HumanValidated,
        ReportReady,
        HumanApprovedForSubmission,
    ]
    .into_iter()
    .find(|state| state_label(*state) == label)
    .ok_or(StorageError::Metadata)
}

/// Steps a person must approve. The rest are taken by the worker once their gate holds.
pub fn needs_approval(to: TriageState) -> bool {
    matches!(
        to,
        TriageState::ApprovedForValidation
            | TriageState::HumanValidated
            | TriageState::HumanApprovedForSubmission
    )
}

fn seconds(value: i64) -> Result<u64, StorageError> {
    Ok(u64::try_from(value)?)
}

/// Open a candidate for an asset of the program, or return the one that already exists.
pub async fn open_candidate(
    pool: &SqlitePool,
    input: CandidateInput<'_>,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<OpenedCandidate, StorageError> {
    if !scope_engine::valid_id(input.program_id)
        || ![input.asset_kind, input.finding_type, input.triage_version]
            .iter()
            .all(|field| identifier(field))
        || input.asset_key.is_empty()
        || input.asset_key.len() > 2_048
    {
        return refuse(FindingFault::InvalidInput);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = i64::try_from(clock()?)?;
    let asset: Option<String> = sqlx::query_scalar(
        "SELECT id FROM assets WHERE program_id = ? AND kind = ? AND canonical_key = ?",
    )
    .bind(input.program_id)
    .bind(input.asset_kind)
    .bind(input.asset_key)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(asset_id) = asset else {
        return refuse(FindingFault::UnknownAsset);
    };
    let candidate_id = stable_id(
        "candidate",
        &[input.program_id, &asset_id, input.finding_type],
    );
    let existing: Option<String> =
        sqlx::query_scalar("SELECT state FROM candidate_findings WHERE id = ?")
            .bind(&candidate_id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(state) = existing {
        return Ok(OpenedCandidate {
            candidate_id,
            asset_id,
            state: parse_state(&state)?,
            replayed: true,
        });
    }
    sqlx::query(
        "INSERT INTO candidate_findings (
             id, program_id, asset_id, finding_type, state, created_at, triage_version
         ) VALUES (?, ?, ?, ?, 'candidate', ?, ?)",
    )
    .bind(&candidate_id)
    .bind(input.program_id)
    .bind(&asset_id)
    .bind(input.finding_type)
    .bind(now)
    .bind(input.triage_version)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(OpenedCandidate {
        candidate_id,
        asset_id,
        state: TriageState::Candidate,
        replayed: false,
    })
}

async fn candidate_row(
    connection: &mut SqliteConnection,
    candidate_id: &str,
) -> Result<(String, TriageState), StorageError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT program_id, state FROM candidate_findings WHERE id = ?")
            .bind(candidate_id)
            .fetch_optional(connection)
            .await?;
    let Some((program, state)) = row else {
        return refuse(FindingFault::UnknownCandidate);
    };
    Ok((program, parse_state(&state)?))
}

fn evidence_open(state: TriageState) -> bool {
    !matches!(
        state,
        TriageState::ReportReady | TriageState::HumanApprovedForSubmission
    )
}

/// Cite an observation as evidence for a candidate. Citing the same observation the same way
/// again is a no-op.
pub async fn attach_evidence(
    pool: &SqlitePool,
    input: EvidenceInput<'_>,
) -> Result<AttachedEvidence, StorageError> {
    if !identifier(input.kind) || !blob_ref(input.redacted_blob_ref) {
        return refuse(FindingFault::InvalidInput);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (program, state) = candidate_row(&mut tx, input.candidate_id).await?;
    let collector: Option<String> =
        sqlx::query_scalar("SELECT collector FROM observations WHERE id = ? AND program_id = ?")
            .bind(input.observation_id)
            .bind(&program)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(collector) = collector else {
        return refuse(FindingFault::UnknownObservation);
    };
    let reproducibility = input.reproducibility.as_str();
    let evidence_id = stable_id(
        "evidence",
        &[
            input.candidate_id,
            input.observation_id,
            input.kind,
            input.redacted_blob_ref,
        ],
    );
    let existing: Option<(String, String)> =
        sqlx::query_as("SELECT reproducibility, provenance FROM evidences WHERE id = ?")
            .bind(&evidence_id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some((stored, provenance)) = existing {
        if stored != reproducibility || provenance != collector {
            return refuse(FindingFault::EvidenceCollision);
        }
        return Ok(AttachedEvidence {
            evidence_id,
            source: collector,
            replayed: true,
        });
    }
    if !evidence_open(state) {
        return refuse(FindingFault::EvidenceFrozen);
    }
    sqlx::query(
        "INSERT INTO evidences (
             id, program_id, candidate_id, observation_id, kind, redacted_blob_ref,
             reproducibility, provenance
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&evidence_id)
    .bind(&program)
    .bind(input.candidate_id)
    .bind(input.observation_id)
    .bind(input.kind)
    .bind(input.redacted_blob_ref)
    .bind(reproducibility)
    .bind(&collector)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(AttachedEvidence {
        evidence_id,
        source: collector,
        replayed: false,
    })
}

async fn evidence_set(
    connection: &mut SqliteConnection,
    candidate_id: &str,
) -> Result<(String, usize, Vec<String>), StorageError> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT id, provenance FROM evidences WHERE candidate_id = ? ORDER BY id")
            .bind(candidate_id)
            .fetch_all(connection)
            .await?;
    let ids: Vec<&str> = rows.iter().map(|(id, _)| id.as_str()).collect();
    let sources = rows
        .iter()
        .map(|(_, source)| source.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let digest = stable_id("evidence-set", &ids);
    Ok((
        digest,
        sources,
        rows.into_iter().map(|(id, _)| id).collect(),
    ))
}

fn operation_hash(
    candidate_id: &str,
    from: TriageState,
    to: TriageState,
    digest: &str,
    report: Option<&(String, String)>,
) -> String {
    let mut fields = vec![candidate_id, state_label(from), state_label(to), digest];
    if let Some((report_id, blob_ref)) = report {
        fields.extend([report_id.as_str(), blob_ref.as_str()]);
    }
    stable_id("candidate-transition", &fields)
}

fn report_step(to: TriageState) -> bool {
    matches!(
        to,
        TriageState::ReportReady | TriageState::HumanApprovedForSubmission
    )
}

/// The newest draft of the candidate and its content reference, if it is sealed.
pub(crate) async fn newest_sealed_draft(
    connection: &mut SqliteConnection,
    candidate_id: &str,
) -> Result<Option<(String, String)>, StorageError> {
    let newest: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT d.id, d.redacted_blob_ref, s.report_id FROM report_drafts d
         LEFT JOIN report_seals s ON s.report_id = d.id
         WHERE d.candidate_id = ? ORDER BY d.revision DESC LIMIT 1",
    )
    .bind(candidate_id)
    .fetch_optional(connection)
    .await?;
    Ok(newest.and_then(|(id, blob_ref, sealed)| sealed.map(|_| (id, blob_ref))))
}

struct Plan {
    program: String,
    transition: CandidateTransition,
    sources: usize,
    evidence_ids: Vec<String>,
}

async fn plan(
    connection: &mut SqliteConnection,
    candidate_id: &str,
    to: TriageState,
) -> Result<Plan, StorageError> {
    let (program, from) = candidate_row(connection, candidate_id).await?;
    if from.transition(to).is_err() {
        return refuse(FindingFault::NotAllowed);
    }
    let rejected: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM human_verdicts WHERE candidate_id = ? AND verdict = 'invalid'
         )",
    )
    .bind(candidate_id)
    .fetch_one(&mut *connection)
    .await?;
    if rejected {
        return refuse(FindingFault::JudgedInvalid);
    }
    let (digest, sources, evidence_ids) = evidence_set(connection, candidate_id).await?;
    let report = if report_step(to) {
        match newest_sealed_draft(connection, candidate_id).await? {
            Some(report) => Some(report),
            None => return refuse(FindingFault::ReportGate),
        }
    } else {
        None
    };
    let transition = CandidateTransition {
        candidate_id: candidate_id.to_owned(),
        from,
        to,
        operation_hash: operation_hash(candidate_id, from, to, &digest, report.as_ref()),
        evidence_digest: digest,
        needs_approval: needs_approval(to),
        report_id: report.map(|(report_id, _)| report_id),
    };
    Ok(Plan {
        program,
        transition,
        sources,
        evidence_ids,
    })
}

/// Record the operation under its hash with its exact evidence set, once. The hash covers every
/// field, so an existing row with the same ID describes the same operation.
async fn record_operation(
    connection: &mut SqliteConnection,
    plan: &Plan,
    now: i64,
) -> Result<(), StorageError> {
    let transition = &plan.transition;
    let inserted = sqlx::query(
        "INSERT INTO candidate_operations (
             id, program_id, candidate_id, from_state, to_state, evidence_digest,
             evidence_count, planned_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
    )
    .bind(&transition.operation_hash)
    .bind(&plan.program)
    .bind(&transition.candidate_id)
    .bind(state_label(transition.from))
    .bind(state_label(transition.to))
    .bind(&transition.evidence_digest)
    .bind(i64::try_from(plan.evidence_ids.len())?)
    .bind(now)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if inserted == 1 {
        for evidence_id in &plan.evidence_ids {
            sqlx::query(
                "INSERT INTO candidate_operation_evidences (operation_id, evidence_id)
                 VALUES (?, ?)",
            )
            .bind(&transition.operation_hash)
            .bind(evidence_id)
            .execute(&mut *connection)
            .await?;
        }
        if let Some(report_id) = &transition.report_id {
            sqlx::query(
                "INSERT INTO candidate_operation_reports (operation_id, report_id) VALUES (?, ?)",
            )
            .bind(&transition.operation_hash)
            .bind(report_id)
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}

/// Record the next step without taking it. The operation hash is what a reviewer approves, and
/// an approval only counts if it was issued after the operation was recorded.
pub async fn plan_transition(
    pool: &SqlitePool,
    candidate_id: &str,
    to: TriageState,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<CandidateTransition, StorageError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = i64::try_from(clock()?)?;
    let plan = plan(&mut tx, candidate_id, to).await?;
    record_operation(&mut tx, &plan, now).await?;
    tx.commit().await?;
    Ok(plan.transition)
}

/// Take one step. Machine steps need their gate to hold; human steps need `approval_id` to name
/// a consumed approval for exactly this transition, under the valid published head.
pub async fn advance_candidate(
    pool: &SqlitePool,
    candidate_id: &str,
    to: TriageState,
    approval_id: Option<&str>,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<CandidateTransition, StorageError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = i64::try_from(clock()?)?;
    let planned = plan(&mut tx, candidate_id, to).await?;
    let (program, transition, sources) = (&planned.program, &planned.transition, planned.sources);
    match (transition.needs_approval, approval_id) {
        (true, None) => return refuse(FindingFault::ApprovalRequired),
        (false, Some(_)) => return refuse(FindingFault::ApprovalNotAccepted),
        _ => {}
    }
    if to == TriageState::EvidenceComplete && sources < MIN_INDEPENDENT_SOURCES {
        return refuse(FindingFault::InsufficientSources);
    }
    match approval_id {
        Some(approval_id) => check_approval(&mut tx, program, transition, approval_id, now).await?,
        None => record_operation(&mut tx, &planned, now).await?,
    }
    let id = stable_id(
        "candidate-step",
        &[candidate_id, state_label(transition.from), state_label(to)],
    );
    sqlx::query(
        "INSERT INTO candidate_transitions (
             id, program_id, candidate_id, from_state, to_state, evidence_digest,
             operation_hash, approval_id, transitioned_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(program)
    .bind(candidate_id)
    .bind(state_label(transition.from))
    .bind(state_label(to))
    .bind(&transition.evidence_digest)
    .bind(&transition.operation_hash)
    .bind(approval_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE candidate_findings SET state = ? WHERE id = ?")
        .bind(state_label(to))
        .bind(candidate_id)
        .execute(&mut *tx)
        .await?;
    let transition = planned.transition;
    tx.commit().await?;
    Ok(transition)
}

async fn check_approval(
    connection: &mut SqliteConnection,
    program: &str,
    transition: &CandidateTransition,
    approval_id: &str,
    now: i64,
) -> Result<(), StorageError> {
    // The approval must be for an operation recorded before it was issued.
    let approval: Option<(String, String, String, Option<i64>)> = sqlx::query_as(
        "SELECT a.state, a.operation_hash, a.scope_snapshot_id, a.consumed_at
         FROM approvals a
         JOIN reviews r ON r.id = a.review_id AND r.program_id = a.program_id
         JOIN candidate_operations o ON o.id = a.operation_hash AND o.planned_at <= a.issued_at
         WHERE a.id = ? AND a.program_id = ? AND r.candidate_id = ?",
    )
    .bind(approval_id)
    .bind(program)
    .bind(&transition.candidate_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((state, hash, snapshot, consumed_at)) = approval else {
        return refuse(FindingFault::ApprovalMismatch);
    };
    let used: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM candidate_transitions WHERE approval_id = ?")
            .bind(approval_id)
            .fetch_optional(&mut *connection)
            .await?;
    if state != "consumed"
        || hash != transition.operation_hash
        || used.is_some()
        || consumed_at.is_none_or(|at| at > now)
    {
        return refuse(FindingFault::ApprovalMismatch);
    }
    let head = load_published_head(connection, program).await?;
    let head_valid = match head.filter(|head| head.id == snapshot) {
        Some(head) => {
            let (valid_from, expires_at): (i64, i64) =
                sqlx::query_as("SELECT valid_from, expires_at FROM scope_snapshots WHERE id = ?")
                    .bind(&head.id)
                    .fetch_one(&mut *connection)
                    .await?;
            (valid_from..expires_at).contains(&now)
        }
        None => false,
    };
    if !head_valid {
        return refuse(FindingFault::StaleSnapshot);
    }
    Ok(())
}

/// Gather a candidate's evidence by source, its history, and observations from sources it does
/// not cite yet on its asset or on assets related to it.
pub async fn correlate_candidate(
    pool: &SqlitePool,
    candidate_id: &str,
) -> Result<CorrelationReport, StorageError> {
    let mut connection = pool.acquire().await?;
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT program_id, asset_id, finding_type, state FROM candidate_findings WHERE id = ?",
    )
    .bind(candidate_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((program_id, asset_id, finding_type, state)) = row else {
        return refuse(FindingFault::UnknownCandidate);
    };
    let (evidence_digest, independent_sources, _) =
        evidence_set(&mut connection, candidate_id).await?;

    let cited: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT e.id, e.provenance, o.observed_at FROM evidences e
         JOIN observations o ON o.id = e.observation_id
         WHERE e.candidate_id = ? ORDER BY e.provenance, o.observed_at, e.id",
    )
    .bind(candidate_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut by_source: BTreeMap<String, SourceEvidence> = BTreeMap::new();
    for (evidence_id, collector, observed_at) in cited {
        let observed_at = seconds(observed_at)?;
        let entry = by_source
            .entry(collector.clone())
            .or_insert_with(|| SourceEvidence {
                collector,
                evidence_ids: Vec::new(),
                first_observed_at: observed_at,
                last_observed_at: observed_at,
            });
        entry.evidence_ids.push(evidence_id);
        entry.first_observed_at = entry.first_observed_at.min(observed_at);
        entry.last_observed_at = entry.last_observed_at.max(observed_at);
    }

    // The newest observation per collector and asset, on the asset itself or one related to it,
    // from collectors the candidate does not cite yet.
    let rows: Vec<(String, String, String, i64, String, String)> = sqlx::query_as(
        "WITH linked (asset_id, via) AS (
             SELECT ?2, 'same_asset'
             UNION SELECT dst_asset_id, relation_type FROM asset_relations
                 WHERE program_id = ?1 AND src_asset_id = ?2
             UNION SELECT src_asset_id, relation_type FROM asset_relations
                 WHERE program_id = ?1 AND dst_asset_id = ?2
         ),
         assets_linked AS (SELECT asset_id, min(via) AS via FROM linked GROUP BY asset_id),
         ranked AS (
             SELECT o.id, o.asset_id, o.collector, o.observed_at, o.status, l.via,
                    row_number() OVER (
                        PARTITION BY o.asset_id, o.collector
                        ORDER BY o.observed_at DESC, o.id DESC
                    ) AS rank
             FROM observations o JOIN assets_linked l ON l.asset_id = o.asset_id
             WHERE o.program_id = ?1
                 AND o.collector NOT IN (SELECT provenance FROM evidences WHERE candidate_id = ?3)
         )
         SELECT id, asset_id, collector, observed_at, status, via FROM ranked
         WHERE rank = 1
         ORDER BY observed_at DESC, id LIMIT ?4",
    )
    .bind(&program_id)
    .bind(&asset_id)
    .bind(candidate_id)
    .bind(MAX_CORROBORATIONS)
    .fetch_all(&mut *connection)
    .await?;
    let corroborating = rows
        .into_iter()
        .map(
            |(observation_id, asset_id, collector, observed_at, status, via)| {
                Ok(Corroboration {
                    observation_id,
                    asset_id,
                    collector,
                    observed_at: seconds(observed_at)?,
                    status,
                    via,
                })
            },
        )
        .collect::<Result<Vec<_>, StorageError>>()?;

    let steps: Vec<(String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT from_state, to_state, approval_id, transitioned_at FROM candidate_transitions
         WHERE candidate_id = ? ORDER BY transitioned_at, rowid",
    )
    .bind(candidate_id)
    .fetch_all(&mut *connection)
    .await?;
    let transitions = steps
        .into_iter()
        .map(|(from, to, approval_id, at)| {
            Ok(TransitionRecord {
                from: parse_state(&from)?,
                to: parse_state(&to)?,
                approval_id,
                transitioned_at: seconds(at)?,
            })
        })
        .collect::<Result<Vec<_>, StorageError>>()?;

    Ok(CorrelationReport {
        candidate_id: candidate_id.to_owned(),
        program_id,
        asset_id,
        finding_type,
        state: parse_state(&state)?,
        independent_sources,
        evidence_digest,
        sources: by_source.into_values().collect(),
        corroborating,
        transitions,
    })
}
