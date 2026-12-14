//! Assisted report drafts (ADR 0013, M7b). A draft is a list of claims, and every claim cites
//! evidence of its own candidate. Drafts are numbered revisions, written in one transaction and
//! sealed. Text that looks like a secret is refused before anything is persisted. A draft may come
//! from a person or a model, and the same checks apply. Nothing here submits a report.

use std::collections::BTreeSet;

use domain::TriageState;
use intel::secrets::{secret_shape, SecretShape};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::{
    findings::{newest_sealed_draft, parse_state},
    stable_id, StorageError,
};

pub const MAX_CLAIMS: usize = 64;
pub const MAX_CLAIM_EVIDENCE: usize = 16;
pub const MAX_CLAIM_CHARS: usize = 4_000;
pub const MAX_TITLE_CHARS: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFault {
    UnknownCandidate,
    /// Drafts follow human validation.
    NotValidated,
    InvalidDraft,
    /// A claim cites evidence that is not evidence of this candidate.
    UnknownEvidence,
    SecretLike(SecretShape),
    NoDraft,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimSection {
    Summary,
    Steps,
    Impact,
    Remediation,
}

impl ClaimSection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Summary => "summary",
            Self::Steps => "steps",
            Self::Impact => "impact",
            Self::Remediation => "remediation",
        }
    }

    fn parse(label: &str) -> Result<Self, StorageError> {
        [Self::Summary, Self::Steps, Self::Impact, Self::Remediation]
            .into_iter()
            .find(|section| section.as_str() == label)
            .ok_or(StorageError::Metadata)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DraftClaim {
    pub key: String,
    pub section: ClaimSection,
    pub text: String,
    /// Evidence IDs of the candidate that support the claim, at least one.
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReportDraft {
    pub title: String,
    pub claims: Vec<DraftClaim>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SavedDraft {
    pub report_id: String,
    pub revision: u32,
    pub blob_ref: String,
    /// The newest draft already had this content; nothing was written.
    pub replayed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CitedEvidence {
    pub evidence_id: String,
    pub kind: String,
    pub source: String,
    pub observation_id: String,
    pub observed_at: u64,
    pub reproducibility: String,
    pub redacted_blob_ref: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReportView {
    pub candidate_id: String,
    pub program_id: String,
    pub asset_kind: String,
    pub asset_key: String,
    pub finding_type: String,
    pub state: TriageState,
    pub report_id: String,
    pub revision: u32,
    pub blob_ref: String,
    pub created_at: u64,
    pub title: String,
    pub claims: Vec<DraftClaim>,
    /// Cited evidence, in order of first citation.
    pub evidence: Vec<CitedEvidence>,
    /// The approval that took this draft to `human_approved_for_submission`, if any.
    pub submission_approval: Option<String>,
}

fn refuse<T>(fault: ReportFault) -> Result<T, StorageError> {
    Err(StorageError::Report(fault))
}

fn key(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

fn readable(text: &str, max_chars: usize) -> bool {
    let chars = text.chars().count();
    (1..=max_chars).contains(&chars)
        && !text.trim().is_empty()
        && text
            .chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\t')
}

fn validate(draft: &ReportDraft) -> Result<(), StorageError> {
    if !readable(&draft.title, MAX_TITLE_CHARS)
        || draft.title.contains('\n')
        || !(1..=MAX_CLAIMS).contains(&draft.claims.len())
    {
        return refuse(ReportFault::InvalidDraft);
    }
    let mut keys = BTreeSet::new();
    for claim in &draft.claims {
        let distinct: BTreeSet<&str> = claim.evidence.iter().map(String::as_str).collect();
        if !key(&claim.key)
            || !keys.insert(claim.key.as_str())
            || !readable(&claim.text, MAX_CLAIM_CHARS)
            || !(1..=MAX_CLAIM_EVIDENCE).contains(&claim.evidence.len())
            || distinct.len() != claim.evidence.len()
        {
            return refuse(ReportFault::InvalidDraft);
        }
    }
    for text in std::iter::once(&draft.title).chain(draft.claims.iter().map(|claim| &claim.text)) {
        if let Some(shape) = secret_shape(text) {
            return refuse(ReportFault::SecretLike(shape));
        }
    }
    Ok(())
}

/// Save a draft as the candidate's next revision and seal it. Saving the content of the newest
/// draft again is a no-op.
pub async fn save_report_draft(
    pool: &SqlitePool,
    candidate_id: &str,
    draft: &ReportDraft,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<SavedDraft, StorageError> {
    validate(draft)?;
    let blob_ref = format!(
        "blake3:{}",
        blake3::hash(&serde_json::to_vec(draft)?).to_hex()
    );
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = i64::try_from(clock()?)?;
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM candidate_findings WHERE id = ?")
            .bind(candidate_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(state) = state else {
        return refuse(ReportFault::UnknownCandidate);
    };
    if !matches!(
        parse_state(&state)?,
        TriageState::HumanValidated | TriageState::ReportReady
    ) {
        return refuse(ReportFault::NotValidated);
    }
    let newest: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT id, revision, redacted_blob_ref FROM report_drafts
         WHERE candidate_id = ? ORDER BY revision DESC LIMIT 1",
    )
    .bind(candidate_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((report_id, revision, _)) =
        newest.as_ref().filter(|(_, _, stored)| *stored == blob_ref)
    {
        return Ok(SavedDraft {
            report_id: report_id.clone(),
            revision: u32::try_from(*revision)?,
            blob_ref,
            replayed: true,
        });
    }
    let known: BTreeSet<String> =
        sqlx::query_scalar("SELECT id FROM evidences WHERE candidate_id = ?")
            .bind(candidate_id)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();
    if draft
        .claims
        .iter()
        .flat_map(|claim| &claim.evidence)
        .any(|evidence| !known.contains(evidence))
    {
        return refuse(ReportFault::UnknownEvidence);
    }

    let revision = newest.map_or(0, |(_, revision, _)| revision) + 1;
    let report_id = stable_id("report", &[candidate_id, &revision.to_string()]);
    sqlx::query(
        "INSERT INTO report_drafts (id, candidate_id, revision, redacted_blob_ref, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&report_id)
    .bind(candidate_id)
    .bind(revision)
    .bind(&blob_ref)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO report_headers (report_id, title) VALUES (?, ?)")
        .bind(&report_id)
        .bind(&draft.title)
        .execute(&mut *tx)
        .await?;
    let mut links = 0_i64;
    for (position, claim) in draft.claims.iter().enumerate() {
        sqlx::query(
            "INSERT INTO report_claims (report_id, claim_key, position, section, text)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&report_id)
        .bind(&claim.key)
        .bind(i64::try_from(position)?)
        .bind(claim.section.as_str())
        .bind(&claim.text)
        .execute(&mut *tx)
        .await?;
        for evidence in &claim.evidence {
            sqlx::query(
                "INSERT INTO report_evidences (candidate_id, report_id, evidence_id, claim_key)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(candidate_id)
            .bind(&report_id)
            .bind(evidence)
            .bind(&claim.key)
            .execute(&mut *tx)
            .await?;
            links += 1;
        }
    }
    sqlx::query("INSERT INTO report_seals (report_id, claim_count, link_count) VALUES (?, ?, ?)")
        .bind(&report_id)
        .bind(i64::try_from(draft.claims.len())?)
        .bind(links)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(SavedDraft {
        report_id,
        revision: u32::try_from(revision)?,
        blob_ref,
        replayed: false,
    })
}

/// The newest sealed draft of a candidate with the evidence it cites.
pub async fn load_report(
    pool: &SqlitePool,
    candidate_id: &str,
) -> Result<ReportView, StorageError> {
    let mut connection = pool.acquire().await?;
    let candidate: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT c.program_id, a.kind, a.canonical_key, c.finding_type, c.state
         FROM candidate_findings c JOIN assets a ON a.id = c.asset_id WHERE c.id = ?",
    )
    .bind(candidate_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((program_id, asset_kind, asset_key, finding_type, state)) = candidate else {
        return refuse(ReportFault::UnknownCandidate);
    };
    let Some((report_id, blob_ref)) = newest_sealed_draft(&mut connection, candidate_id).await?
    else {
        return refuse(ReportFault::NoDraft);
    };
    let (revision, created_at, title): (i64, i64, String) = sqlx::query_as(
        "SELECT d.revision, d.created_at, h.title FROM report_drafts d
         JOIN report_headers h ON h.report_id = d.id WHERE d.id = ?",
    )
    .bind(&report_id)
    .fetch_one(&mut *connection)
    .await?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT claim_key, section, text FROM report_claims WHERE report_id = ? ORDER BY position",
    )
    .bind(&report_id)
    .fetch_all(&mut *connection)
    .await?;
    let links: Vec<(String, String)> = sqlx::query_as(
        "SELECT claim_key, evidence_id FROM report_evidences WHERE report_id = ?
         ORDER BY rowid",
    )
    .bind(&report_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut claims = Vec::with_capacity(rows.len());
    let mut order: Vec<String> = Vec::new();
    for (key, section, text) in rows {
        let evidence: Vec<String> = links
            .iter()
            .filter(|(claim, _)| *claim == key)
            .map(|(_, evidence)| evidence.clone())
            .collect();
        for id in &evidence {
            if !order.contains(id) {
                order.push(id.clone());
            }
        }
        claims.push(DraftClaim {
            key,
            section: ClaimSection::parse(&section)?,
            text,
            evidence,
        });
    }
    let mut evidence = Vec::with_capacity(order.len());
    for evidence_id in order {
        let (kind, source, observation_id, observed_at, reproducibility, redacted_blob_ref): (
            String,
            String,
            String,
            i64,
            String,
            String,
        ) = sqlx::query_as(
            "SELECT e.kind, e.provenance, e.observation_id, o.observed_at, e.reproducibility,
                    e.redacted_blob_ref
             FROM evidences e JOIN observations o ON o.id = e.observation_id
             WHERE e.id = ?",
        )
        .bind(&evidence_id)
        .fetch_one(&mut *connection)
        .await?;
        evidence.push(CitedEvidence {
            evidence_id,
            kind,
            source,
            observation_id,
            observed_at: u64::try_from(observed_at)?,
            reproducibility,
            redacted_blob_ref,
        });
    }
    let submission_approval: Option<String> = sqlx::query_scalar(
        "SELECT t.approval_id FROM candidate_transitions t
         JOIN candidate_operation_reports r ON r.operation_id = t.operation_hash
         WHERE t.candidate_id = ? AND t.to_state = 'human_approved_for_submission'
             AND r.report_id = ?",
    )
    .bind(candidate_id)
    .bind(&report_id)
    .fetch_optional(&mut *connection)
    .await?
    .flatten();
    Ok(ReportView {
        candidate_id: candidate_id.to_owned(),
        program_id,
        asset_kind,
        asset_key,
        finding_type,
        state: parse_state(&state)?,
        report_id,
        revision: u32::try_from(revision)?,
        blob_ref,
        created_at: u64::try_from(created_at)?,
        title,
        claims,
        evidence,
        submission_approval,
    })
}
