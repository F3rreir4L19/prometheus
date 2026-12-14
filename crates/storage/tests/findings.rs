use domain::{CollectionCompleteness, ProgramId, TriageState::*};
use scope_engine::ScopeEngine;
use sqlx::SqlitePool;
use storage::{
    active_snapshot_id, advance_candidate, attach_evidence, correlate_candidate, open_candidate,
    open_in_memory, plan_transition, publish_reviewed_scope, record_passive_run, CandidateInput,
    EvidenceInput, FindingFault, PassiveRunInput, Reproducibility, StorageError,
};

const NOW: u64 = 50;
const BLOB_A: &str = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
const BLOB_B: &str = "blake3:2222222222222222222222222222222222222222222222222222222222222222";

fn scope(program: &str, id: &str, previous: Option<&str>) -> anyhow::Result<ScopeEngine> {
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

fn clock() -> Result<u64, StorageError> {
    Ok(NOW)
}

fn fault<T: std::fmt::Debug>(result: Result<T, StorageError>) -> FindingFault {
    match result {
        Err(StorageError::Finding(fault)) => fault,
        other => panic!("expected a finding fault, got {other:?}"),
    }
}

/// A program with `a.example.test` and `b.example.test` seen by the local inventory.
async fn lab(program: &str) -> anyhow::Result<SqlitePool> {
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

async fn add_program(pool: &SqlitePool, program: &str) -> anyhow::Result<()> {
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

async fn asset(pool: &SqlitePool, program: &str, key: &str) -> anyhow::Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM assets WHERE program_id = ? AND kind = 'host' AND canonical_key = ?",
    )
    .bind(program)
    .bind(key)
    .fetch_one(pool)
    .await?)
}

async fn observation_of(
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
async fn observe(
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

async fn open(pool: &SqlitePool, program: &str, key: &str) -> anyhow::Result<String> {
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

fn cite<'a>(candidate: &'a str, observation: &'a str, blob: &'a str) -> EvidenceInput<'a> {
    EvidenceInput {
        candidate_id: candidate,
        observation_id: observation,
        kind: "dns-answer",
        redacted_blob_ref: blob,
        reproducibility: Reproducibility::Deterministic,
    }
}

/// A candidate with evidence from two collectors, waiting for human review.
async fn reviewable(pool: &SqlitePool) -> anyhow::Result<String> {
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
enum Approval {
    Pending,
    Consumed,
}

/// A review of the candidate and an approval of `operation_hash` under the current head. The
/// approval ledger itself is M5a: this writes the rows it would leave behind.
async fn approval(
    pool: &SqlitePool,
    candidate: &str,
    operation_hash: &str,
    state: Approval,
) -> anyhow::Result<String> {
    approval_at(pool, candidate, operation_hash, state, NOW as i64).await
}

async fn approval_at(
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
        sqlx::query("UPDATE approvals SET state = 'consumed', consumed_at = ? WHERE id = ?")
            .bind(issued_at)
            .bind(&id)
            .execute(pool)
            .await?;
    }
    Ok(id)
}

#[tokio::test]
async fn one_collector_never_completes_the_evidence() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = open(&pool, "lab", "a.example.test").await?;
    let local = observation_of(&pool, "lab", "a.example.test", "local_inventory").await?;
    attach_evidence(&pool, cite(&candidate, &local, BLOB_A)).await?;
    let mut again = cite(&candidate, &local, BLOB_B);
    again.kind = "http-banner";
    attach_evidence(&pool, again).await?;

    let report = correlate_candidate(&pool, &candidate).await?;
    assert_eq!(report.independent_sources, 1);
    assert_eq!(report.sources[0].evidence_ids.len(), 2);
    assert_eq!(
        fault(advance_candidate(&pool, &candidate, EvidenceComplete, None, clock).await),
        FindingFault::InsufficientSources
    );
    // The database refuses the step even when the check is skipped.
    let plan = plan_transition(&pool, &candidate, EvidenceComplete, clock).await?;
    let forced = sqlx::query(
        "INSERT INTO candidate_transitions (
             id, program_id, candidate_id, from_state, to_state, evidence_digest,
             operation_hash, transitioned_at
         ) VALUES ('forced', 'lab', ?, 'candidate', 'evidence_complete', ?, ?, ?)",
    )
    .bind(&candidate)
    .bind(&plan.evidence_digest)
    .bind(&plan.operation_hash)
    .bind(NOW as i64)
    .execute(&pool)
    .await;
    assert!(forced.is_err());

    // A second collector is offered as corroboration, then cited.
    let katana = observe(&pool, "lab", "a.example.test", "katana", 20).await?;
    let report = correlate_candidate(&pool, &candidate).await?;
    let offered: Vec<_> = report
        .corroborating
        .iter()
        .map(|c| (c.observation_id.as_str(), c.via.as_str()))
        .collect();
    assert_eq!(offered, [(katana.as_str(), "same_asset")]);
    attach_evidence(&pool, cite(&candidate, &katana, BLOB_A)).await?;
    let step = advance_candidate(&pool, &candidate, EvidenceComplete, None, clock).await?;
    assert!(!step.needs_approval);
    let report = correlate_candidate(&pool, &candidate).await?;
    assert_eq!(report.independent_sources, 2);
    assert_eq!(report.state, EvidenceComplete);
    assert!(report.corroborating.is_empty());
    assert_eq!(report.transitions.len(), 1);
    Ok(())
}

#[tokio::test]
async fn related_assets_are_offered_with_their_relation() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = open(&pool, "lab", "a.example.test").await?;
    let a = asset(&pool, "lab", "a.example.test").await?;
    let b = asset(&pool, "lab", "b.example.test").await?;
    let link = observation_of(&pool, "lab", "b.example.test", "local_inventory").await?;
    sqlx::query(
        "INSERT INTO asset_relations (program_id, src_asset_id, dst_asset_id, relation_type,
                                      observation_id)
         VALUES ('lab', ?, ?, 'cname', ?)",
    )
    .bind(&a)
    .bind(&b)
    .bind(&link)
    .execute(&pool)
    .await?;
    let older = observe(&pool, "lab", "b.example.test", "har", 15).await?;
    let newer = observe(&pool, "lab", "b.example.test", "har", 30).await?;

    let report = correlate_candidate(&pool, &candidate).await?;
    let har: Vec<_> = report
        .corroborating
        .iter()
        .filter(|c| c.collector == "har")
        .collect();
    assert_eq!(har.len(), 1, "only the newest per collector and asset");
    assert_eq!(har[0].observation_id, newer);
    assert_ne!(har[0].observation_id, older);
    assert_eq!(har[0].via, "cname");
    assert_eq!(har[0].asset_id, b);
    Ok(())
}

#[tokio::test]
async fn human_steps_need_a_consumed_approval_for_that_exact_step() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = reviewable(&pool).await?;

    let plan = plan_transition(&pool, &candidate, ApprovedForValidation, clock).await?;
    assert!(plan.needs_approval);
    assert_eq!(
        fault(advance_candidate(&pool, &candidate, ApprovedForValidation, None, clock).await),
        FindingFault::ApprovalRequired
    );
    let pending = approval(&pool, &candidate, &plan.operation_hash, Approval::Pending).await?;
    assert_eq!(
        fault(
            advance_candidate(
                &pool,
                &candidate,
                ApprovedForValidation,
                Some(&pending),
                clock
            )
            .await
        ),
        FindingFault::ApprovalMismatch
    );
    let other_step = plan_transition(&pool, &candidate, HumanReviewRequired, clock).await;
    assert_eq!(fault(other_step), FindingFault::NotAllowed);
    let wrong = approval(&pool, &candidate, &"f".repeat(64), Approval::Consumed).await?;
    assert_eq!(
        fault(
            advance_candidate(
                &pool,
                &candidate,
                ApprovedForValidation,
                Some(&wrong),
                clock
            )
            .await
        ),
        FindingFault::ApprovalMismatch
    );
    // Machine steps never take one, and the steps cannot be skipped.
    assert_eq!(
        fault(advance_candidate(&pool, &candidate, HumanValidated, Some(&wrong), clock).await),
        FindingFault::NotAllowed
    );

    let good = approval(&pool, &candidate, &plan.operation_hash, Approval::Consumed).await?;
    let step =
        advance_candidate(&pool, &candidate, ApprovedForValidation, Some(&good), clock).await?;
    assert_eq!(step, plan);

    // The same approval cannot carry the next step.
    assert_eq!(
        fault(advance_candidate(&pool, &candidate, HumanValidated, Some(&good), clock).await),
        FindingFault::ApprovalMismatch
    );
    let next = plan_transition(&pool, &candidate, HumanValidated, clock).await?;
    let validated = approval(&pool, &candidate, &next.operation_hash, Approval::Consumed).await?;
    advance_candidate(&pool, &candidate, HumanValidated, Some(&validated), clock).await?;

    // Reports are M7b: nothing reaches report_ready yet.
    assert_eq!(
        fault(advance_candidate(&pool, &candidate, ReportReady, None, clock).await),
        FindingFault::ReportGate
    );
    let report = correlate_candidate(&pool, &candidate).await?;
    assert_eq!(report.state, HumanValidated);
    let approvals: Vec<_> = report
        .transitions
        .iter()
        .map(|t| t.approval_id.as_deref())
        .collect();
    assert_eq!(
        approvals,
        [None, None, Some(good.as_str()), Some(validated.as_str())]
    );
    Ok(())
}

#[tokio::test]
async fn machine_steps_refuse_an_approval() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = open(&pool, "lab", "a.example.test").await?;
    let local = observation_of(&pool, "lab", "a.example.test", "local_inventory").await?;
    let katana = observe(&pool, "lab", "a.example.test", "katana", 20).await?;
    attach_evidence(&pool, cite(&candidate, &local, BLOB_A)).await?;
    attach_evidence(&pool, cite(&candidate, &katana, BLOB_B)).await?;
    let plan = plan_transition(&pool, &candidate, EvidenceComplete, clock).await?;
    let approval = approval(&pool, &candidate, &plan.operation_hash, Approval::Consumed).await?;
    assert_eq!(
        fault(advance_candidate(&pool, &candidate, EvidenceComplete, Some(&approval), clock).await),
        FindingFault::ApprovalNotAccepted
    );
    Ok(())
}

#[tokio::test]
async fn new_evidence_or_a_new_scope_revision_voids_the_approval() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = reviewable(&pool).await?;
    let plan = plan_transition(&pool, &candidate, ApprovedForValidation, clock).await?;
    let approved = approval(&pool, &candidate, &plan.operation_hash, Approval::Consumed).await?;

    // Evidence that arrives after the reviewer approved changes the operation.
    let har_seen = observe(&pool, "lab", "a.example.test", "har", 25).await?;
    attach_evidence(&pool, cite(&candidate, &har_seen, BLOB_A)).await?;
    let replanned = plan_transition(&pool, &candidate, ApprovedForValidation, clock).await?;
    assert_ne!(replanned.operation_hash, plan.operation_hash);
    assert_eq!(
        fault(
            advance_candidate(
                &pool,
                &candidate,
                ApprovedForValidation,
                Some(&approved),
                clock
            )
            .await
        ),
        FindingFault::ApprovalMismatch
    );

    // An approval issued under a revision that is no longer the head is stale.
    let current = approval(
        &pool,
        &candidate,
        &replanned.operation_hash,
        Approval::Consumed,
    )
    .await?;
    publish_reviewed_scope(&pool, &scope("lab", "lab-r2", Some("lab-r1"))?, clock).await?;
    assert_eq!(
        fault(
            advance_candidate(
                &pool,
                &candidate,
                ApprovedForValidation,
                Some(&current),
                clock
            )
            .await
        ),
        FindingFault::StaleSnapshot
    );
    // An expired head is stale too.
    let fresh = approval(
        &pool,
        &candidate,
        &replanned.operation_hash,
        Approval::Consumed,
    )
    .await?;
    let late = || Ok(150);
    assert_eq!(
        fault(
            advance_candidate(&pool, &candidate, ApprovedForValidation, Some(&fresh), late).await
        ),
        FindingFault::StaleSnapshot
    );
    advance_candidate(
        &pool,
        &candidate,
        ApprovedForValidation,
        Some(&fresh),
        clock,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn opening_and_citing_are_idempotent_and_bounded_to_the_program() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    add_program(&pool, "Other_Program").await?;
    // Program IDs follow the scope contract, which allows capitals and underscores.
    open(&pool, "Other_Program", "a.example.test").await?;
    let first = open_candidate(
        &pool,
        CandidateInput {
            program_id: "lab",
            asset_kind: "host",
            asset_key: "a.example.test",
            finding_type: "dangling-cname",
            triage_version: "rules-1",
        },
        clock,
    )
    .await?;
    assert!(!first.replayed);
    let candidate = first.candidate_id;
    assert!(
        open_candidate(
            &pool,
            CandidateInput {
                program_id: "lab",
                asset_kind: "host",
                asset_key: "a.example.test",
                finding_type: "dangling-cname",
                triage_version: "rules-2",
            },
            clock,
        )
        .await?
        .replayed
    );
    for (program, key, kind, expected) in [
        (
            "lab",
            "missing.example.test",
            "host",
            FindingFault::UnknownAsset,
        ),
        ("lab", "a.example.test", "Host", FindingFault::InvalidInput),
        (
            "lab inventory",
            "a.example.test",
            "host",
            FindingFault::InvalidInput,
        ),
    ] {
        let opened = open_candidate(
            &pool,
            CandidateInput {
                program_id: program,
                asset_kind: kind,
                asset_key: key,
                finding_type: "dangling-cname",
                triage_version: "rules-1",
            },
            clock,
        )
        .await;
        assert_eq!(fault(opened), expected);
    }

    let local = observation_of(&pool, "lab", "a.example.test", "local_inventory").await?;
    let cited = attach_evidence(&pool, cite(&candidate, &local, BLOB_A)).await?;
    assert_eq!(cited.source, "local_inventory");
    assert!(!cited.replayed);
    assert!(
        attach_evidence(&pool, cite(&candidate, &local, BLOB_A))
            .await?
            .replayed
    );
    let mut changed = cite(&candidate, &local, BLOB_A);
    changed.reproducibility = Reproducibility::Intermittent;
    assert_eq!(
        fault(attach_evidence(&pool, changed).await),
        FindingFault::EvidenceCollision
    );
    let foreign =
        observation_of(&pool, "Other_Program", "a.example.test", "local_inventory").await?;
    assert_eq!(
        fault(attach_evidence(&pool, cite(&candidate, &foreign, BLOB_A)).await),
        FindingFault::UnknownObservation
    );
    for blob in [
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "blake3:ABCDEF1111111111111111111111111111111111111111111111111111111111",
        "blake3:11",
    ] {
        assert_eq!(
            fault(attach_evidence(&pool, cite(&candidate, &local, blob)).await),
            FindingFault::InvalidInput
        );
    }
    assert_eq!(
        fault(attach_evidence(&pool, cite("missing", &local, BLOB_A)).await),
        FindingFault::UnknownCandidate
    );
    Ok(())
}

#[tokio::test]
async fn direct_writes_cannot_bypass_the_rules() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = reviewable(&pool).await?;
    let local = observation_of(&pool, "lab", "a.example.test", "local_inventory").await?;
    let asset_id = asset(&pool, "lab", "a.example.test").await?;

    let refused = [
        sqlx::query("UPDATE candidate_findings SET state = 'human_validated' WHERE id = ?")
            .bind(&candidate)
            .execute(&pool)
            .await,
        sqlx::query("UPDATE candidate_findings SET finding_type = 'other' WHERE id = ?")
            .bind(&candidate)
            .execute(&pool)
            .await,
        sqlx::query("DELETE FROM candidate_findings WHERE id = ?")
            .bind(&candidate)
            .execute(&pool)
            .await,
        sqlx::query("DELETE FROM evidences WHERE candidate_id = ?")
            .bind(&candidate)
            .execute(&pool)
            .await,
        sqlx::query("UPDATE evidences SET provenance = 'model' WHERE candidate_id = ?")
            .bind(&candidate)
            .execute(&pool)
            .await,
        sqlx::query("DELETE FROM candidate_transitions WHERE candidate_id = ?")
            .bind(&candidate)
            .execute(&pool)
            .await,
        // A model cannot pose as a source: provenance must be the observation's collector.
        sqlx::query(
            "INSERT INTO evidences (id, program_id, candidate_id, observation_id, kind,
                                    redacted_blob_ref, reproducibility, provenance)
             VALUES ('forged', 'lab', ?, ?, 'llm', ?, 'deterministic', 'model')",
        )
        .bind(&candidate)
        .bind(&local)
        .bind(BLOB_A)
        .execute(&pool)
        .await,
        sqlx::query(
            "INSERT INTO candidate_findings (id, program_id, asset_id, finding_type, state,
                                             created_at, triage_version)
             VALUES ('skip', 'lab', ?, 'x', 'report_ready', 1, 'v')",
        )
        .bind(&asset_id)
        .execute(&pool)
        .await,
        // A human step without an approval.
        sqlx::query(
            "INSERT INTO candidate_transitions (
                 id, program_id, candidate_id, from_state, to_state, evidence_digest,
                 operation_hash, transitioned_at
             ) VALUES ('forced', 'lab', ?, 'human_review_required', 'approved_for_validation',
                       ?, ?, 50)",
        )
        .bind(&candidate)
        .bind("0".repeat(64))
        .bind("0".repeat(64))
        .execute(&pool)
        .await,
    ];
    for (index, result) in refused.iter().enumerate() {
        assert!(result.is_err(), "write {index} was accepted");
    }
    let report = correlate_candidate(&pool, &candidate).await?;
    assert_eq!(report.state, HumanReviewRequired);
    assert_eq!(report.independent_sources, 2);
    Ok(())
}

async fn force_step(
    pool: &SqlitePool,
    candidate: &str,
    (from, to): (&str, &str),
    digest: &str,
    hash: &str,
    approval: Option<&str>,
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO candidate_transitions (
             id, program_id, candidate_id, from_state, to_state, evidence_digest,
             operation_hash, approval_id, transitioned_at
         ) VALUES ('forced', 'lab', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(candidate)
    .bind(from)
    .bind(to)
    .bind(digest)
    .bind(hash)
    .bind(approval)
    .bind(at)
    .execute(pool)
    .await
    .map(|_| ())
}

#[tokio::test]
async fn the_database_binds_approvals_to_the_recorded_operation() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = reviewable(&pool).await?;
    let review = "human_review_required";
    let approve = "approved_for_validation";

    // An approval issued before its operation was recorded does not count.
    let early = plan_transition(&pool, &candidate, ApprovedForValidation, clock).await?;
    let issued_first = approval_at(
        &pool,
        &candidate,
        &early.operation_hash,
        Approval::Consumed,
        NOW as i64 - 10,
    )
    .await?;
    assert_eq!(
        fault(
            advance_candidate(
                &pool,
                &candidate,
                ApprovedForValidation,
                Some(&issued_first),
                clock
            )
            .await
        ),
        FindingFault::ApprovalMismatch
    );
    assert!(
        force_step(
            &pool,
            &candidate,
            (review, approve),
            &early.evidence_digest,
            &early.operation_hash,
            Some(&issued_first),
            NOW as i64,
        )
        .await
        .is_err(),
        "an approval issued before its operation was accepted"
    );

    // The approved hash cannot be carried by a step that is not its operation.
    let approved = approval(&pool, &candidate, &early.operation_hash, Approval::Consumed).await?;
    let skipped = force_step(
        &pool,
        &candidate,
        ("approved_for_validation", "human_validated"),
        &early.evidence_digest,
        &early.operation_hash,
        Some(&approved),
        NOW as i64,
    )
    .await;
    assert!(
        skipped.is_err(),
        "a hash moved to another step was accepted"
    );
    // A made-up hash names no recorded operation.
    assert!(force_step(
        &pool,
        &candidate,
        (review, approve),
        &early.evidence_digest,
        &"e".repeat(64),
        Some(&approved),
        NOW as i64,
    )
    .await
    .is_err());

    // After new evidence, the old hash no longer describes the candidate.
    let har_seen = observe(&pool, "lab", "a.example.test", "har", 25).await?;
    attach_evidence(&pool, cite(&candidate, &har_seen, BLOB_A)).await?;
    assert!(
        force_step(
            &pool,
            &candidate,
            (review, approve),
            &early.evidence_digest,
            &early.operation_hash,
            Some(&approved),
            NOW as i64,
        )
        .await
        .is_err(),
        "a hash over an older evidence set was accepted"
    );

    // An expired head refuses the step even when every hash matches.
    let current = plan_transition(&pool, &candidate, ApprovedForValidation, clock).await?;
    let fresh = approval(
        &pool,
        &candidate,
        &current.operation_hash,
        Approval::Consumed,
    )
    .await?;
    assert!(
        force_step(
            &pool,
            &candidate,
            (review, approve),
            &current.evidence_digest,
            &current.operation_hash,
            Some(&fresh),
            150,
        )
        .await
        .is_err(),
        "a step after the head expired was accepted"
    );
    // The same write inside the window is the one that goes through.
    force_step(
        &pool,
        &candidate,
        (review, approve),
        &current.evidence_digest,
        &current.operation_hash,
        Some(&fresh),
        NOW as i64,
    )
    .await?;
    Ok(())
}
