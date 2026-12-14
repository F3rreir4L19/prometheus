//! Shared fixtures: a synthetic program, observations and the approval rows M5a would leave.
#![allow(dead_code)]

use domain::{CollectionCompleteness, ProgramId, TriageState::*};
use scope_engine::ScopeEngine;
use sqlx::SqlitePool;
use storage::{
    active_snapshot_id, advance_candidate, attach_evidence, open_candidate, open_in_memory,
    publish_reviewed_scope, record_passive_run, CandidateInput, EvidenceInput, FindingFault,
    PassiveRunInput, Reproducibility, StorageError,
};

pub const NOW: u64 = 50;
pub const BLOB_A: &str = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
pub const BLOB_B: &str = "blake3:2222222222222222222222222222222222222222222222222222222222222222";

pub fn scope(program: &str, id: &str, previous: Option<&str>) -> anyhow::Result<ScopeEngine> {
    let previous = previous.unwrap_or("null");
    let yaml = format!(
        r#"version: 1
snapshot:
  id: {id}
  program_id: {program}
  source: manual_reviewed
  valid_from: 1
  expires_at: 100
  supersedes_id: {previous}
  rules:
    - {{ id: allow, effect: allow, kind: wildcard, target: '*.example.test', actions: [passive] }}
"#,
    );
    Ok(ScopeEngine::from_yaml(yaml.as_bytes())?)
}

pub fn clock() -> Result<u64, StorageError> {
    Ok(NOW)
}

pub fn fault<T: std::fmt::Debug>(result: Result<T, StorageError>) -> FindingFault {
    match result {
        Err(StorageError::Finding(fault)) => fault,
        other => panic!("expected a finding fault, got {other:?}"),
    }
}

/// A program with `a.example.test` and `b.example.test` seen by the local inventory.
pub async fn lab(program: &str) -> anyhow::Result<SqlitePool> {
    let pool = open_in_memory().await?;
    let engine = scope(program, &format!("{program}-r1"), None)?;
    publish_reviewed_scope(&pool, &engine, clock).await?;
    let domains = vec!["a.example.test".to_owned(), "b.example.test".to_owned()];
    record_passive_run(
        &pool,
        &engine,
        PassiveRunInput {
            run_key: "first",
            observed_at: 10,
            completeness: CollectionCompleteness::Complete,
            domains: &domains,
        },
        clock,
    )
    .await?;
    Ok(pool)
}

pub async fn add_program(pool: &SqlitePool, program: &str) -> anyhow::Result<()> {
    let engine = scope(program, &format!("{program}-r1"), None)?;
    publish_reviewed_scope(pool, &engine, clock).await?;
    let domains = vec!["a.example.test".to_owned()];
    record_passive_run(
        pool,
        &engine,
        PassiveRunInput {
            run_key: "first",
            observed_at: 10,
            completeness: CollectionCompleteness::Complete,
            domains: &domains,
        },
        clock,
    )
    .await?;
    Ok(())
}

pub async fn asset(pool: &SqlitePool, program: &str, key: &str) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM assets WHERE program_id = ? AND kind = 'host' AND canonical_key = ?",
    )
    .bind(program)
    .bind(key)
    .fetch_one(pool)
    .await?)
}

pub async fn observation_of(
    pool: &SqlitePool,
    program: &str,
    key: &str,
    collector: &str,
) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT o.id FROM observations o JOIN assets a ON a.id = o.asset_id
         WHERE o.program_id = ? AND a.canonical_key = ? AND o.collector = ?
         ORDER BY o.observed_at DESC LIMIT 1",
    )
    .bind(program)
    .bind(key)
    .bind(collector)
    .fetch_one(pool)
    .await?)
}

/// A synthetic observation from a second collector.
pub async fn observe(
    pool: &SqlitePool,
    program: &str,
    key: &str,
    collector: &str,
    observed_at: i64,
) -> anyhow::Result<String> {
    let asset_id = asset(pool, program, key).await?;
    let snapshot = active_snapshot_id(pool, &ProgramId(program.to_owned()), NOW)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no active scope"))?;
    let id = format!("{collector}-{key}-{observed_at}");
    sqlx::query(
        "INSERT INTO observations (
             id, program_id, asset_id, scope_snapshot_id, observed_at, collector, status,
             metadata_json
         ) VALUES (?, ?, ?, ?, ?, ?, 'present', '{}')",
    )
    .bind(&id)
    .bind(program)
    .bind(&asset_id)
    .bind(&snapshot.0)
    .bind(observed_at)
    .bind(collector)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn open(pool: &SqlitePool, program: &str, key: &str) -> anyhow::Result<String> {
    Ok(open_candidate(
        pool,
        CandidateInput {
            program_id: program,
            asset_kind: "host",
            asset_key: key,
            finding_type: "dangling-cname",
            triage_version: "rules-1",
        },
        clock,
    )
    .await?
    .candidate_id)
}

pub fn cite<'a>(candidate: &'a str, observation: &'a str, blob: &'a str) -> EvidenceInput<'a> {
    EvidenceInput {
        candidate_id: candidate,
        observation_id: observation,
        kind: "dns-answer",
        redacted_blob_ref: blob,
        reproducibility: Reproducibility::Deterministic,
    }
}

/// A candidate with evidence from two collectors, waiting for human review.
pub async fn reviewable(pool: &SqlitePool) -> anyhow::Result<String> {
    let candidate = open(pool, "lab", "a.example.test").await?;
    let local = observation_of(pool, "lab", "a.example.test", "local_inventory").await?;
    let katana = observe(pool, "lab", "a.example.test", "katana", 20).await?;
    attach_evidence(pool, cite(&candidate, &local, BLOB_A)).await?;
    attach_evidence(pool, cite(&candidate, &katana, BLOB_B)).await?;
    advance_candidate(pool, &candidate, EvidenceComplete, None, clock).await?;
    advance_candidate(pool, &candidate, HumanReviewRequired, None, clock).await?;
    Ok(candidate)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Approval {
    Pending,
    Consumed,
}

/// A review of the candidate and an approval of `operation_hash` under the current head. The
/// approval ledger (M5a) leaves the same rows behind after a signed confirmation.
pub async fn approval(
    pool: &SqlitePool,
    candidate: &str,
    operation_hash: &str,
    state: Approval,
) -> anyhow::Result<String> {
    approval_at(pool, candidate, operation_hash, state, NOW as i64).await
}

pub async fn approval_at(
    pool: &SqlitePool,
    candidate: &str,
    operation_hash: &str,
    state: Approval,
    issued_at: i64,
) -> anyhow::Result<String> {
    let snapshot = active_snapshot_id(pool, &ProgramId("lab".to_owned()), NOW)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no active scope"))?;
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM approvals")
        .fetch_one(pool)
        .await?;
    let review = format!("review-{n}");
    let id = format!("approval-{n}");
    sqlx::query(
        "INSERT INTO reviews (id, program_id, candidate_id, reviewer_id, verdict, reviewed_at)
         VALUES (?, 'lab', ?, 'reviewer', 'approve', ?)",
    )
    .bind(&review)
    .bind(candidate)
    .bind(NOW as i64)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO approvals (
             id, program_id, review_id, scope_snapshot_id, operation_hash, nonce, issued_at,
             expires_at, state
         ) VALUES (?, 'lab', ?, ?, ?, ?, ?, ?, 'pending')",
    )
    .bind(&id)
    .bind(&review)
    .bind(&snapshot.0)
    .bind(operation_hash)
    .bind(format!("nonce-{n}"))
    .bind(issued_at)
    .bind(NOW as i64 + 60)
    .execute(pool)
    .await?;
    if state == Approval::Consumed {
        sqlx::query(
            "UPDATE approvals SET state = 'consumed', consumed_at = ?, consumed_by = 'reviewer',
                 consumed_chat_id = 1
             WHERE id = ?",
        )
        .bind(issued_at)
        .bind(&id)
        .execute(pool)
        .await?;
    }
    Ok(id)
}
