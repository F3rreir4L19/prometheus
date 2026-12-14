mod support;

use domain::TriageState::{self, *};
use sqlx::SqlitePool;
use storage::{
    advance_candidate, attach_evidence, correlate_candidate, load_report, plan_transition,
    save_report_draft, ClaimSection, DraftClaim, FindingFault, ReportDraft, ReportFault,
    StorageError,
};
use support::*;

fn report_fault<T: std::fmt::Debug>(result: Result<T, StorageError>) -> ReportFault {
    match result {
        Err(StorageError::Report(fault)) => fault,
        other => panic!("expected a report fault, got {other:?}"),
    }
}

/// Take a human step with an approval issued after the step was planned.
async fn approve(pool: &SqlitePool, candidate: &str, to: TriageState) -> anyhow::Result<String> {
    let plan = plan_transition(pool, candidate, to, clock).await?;
    let id = approval(pool, candidate, &plan.operation_hash, Approval::Consumed).await?;
    advance_candidate(pool, candidate, to, Some(&id), clock).await?;
    Ok(id)
}

/// A candidate a reviewer validated, with its two pieces of evidence.
async fn validated(pool: &SqlitePool) -> anyhow::Result<(String, Vec<String>)> {
    let candidate = reviewable(pool).await?;
    approve(pool, &candidate, ApprovedForValidation).await?;
    approve(pool, &candidate, HumanValidated).await?;
    let evidence = correlate_candidate(pool, &candidate)
        .await?
        .sources
        .into_iter()
        .flat_map(|source| source.evidence_ids)
        .collect();
    Ok((candidate, evidence))
}

fn claim(key: &str, section: ClaimSection, text: &str, evidence: &[&String]) -> DraftClaim {
    DraftClaim {
        key: key.to_owned(),
        section,
        text: text.to_owned(),
        evidence: evidence.iter().map(|id| (*id).clone()).collect(),
    }
}

fn draft(evidence: &[String], title: &str) -> ReportDraft {
    ReportDraft {
        title: title.to_owned(),
        claims: vec![
            claim(
                "summary",
                ClaimSection::Summary,
                "The CNAME of a.example.test points at an unclaimed host.",
                &[&evidence[0], &evidence[1]],
            ),
            claim(
                "impact",
                ClaimSection::Impact,
                "Whoever claims the host serves content under the program's name.",
                &[&evidence[1]],
            ),
        ],
    }
}

#[tokio::test]
async fn drafts_cite_only_their_candidates_evidence_and_no_secrets() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    // Before human validation there is nothing to report.
    let early = reviewable(&pool).await?;
    let early_evidence: Vec<String> = correlate_candidate(&pool, &early)
        .await?
        .sources
        .into_iter()
        .flat_map(|source| source.evidence_ids)
        .collect();
    assert_eq!(
        report_fault(
            save_report_draft(&pool, &early, &draft(&early_evidence, "Early"), clock).await
        ),
        ReportFault::NotValidated
    );

    let other = open(&pool, "lab", "b.example.test").await?;
    let b_local = observation_of(&pool, "lab", "b.example.test", "local_inventory").await?;
    let foreign = attach_evidence(&pool, cite(&other, &b_local, BLOB_A))
        .await?
        .evidence_id;
    let (candidate, evidence) = (early, early_evidence);
    approve(&pool, &candidate, ApprovedForValidation).await?;
    approve(&pool, &candidate, HumanValidated).await?;

    let mut no_claims = draft(&evidence, "Takeover");
    no_claims.claims.clear();
    let mut uncited = draft(&evidence, "Takeover");
    uncited.claims[1].evidence.clear();
    let mut repeated_key = draft(&evidence, "Takeover");
    repeated_key.claims[1].key = "summary".to_owned();
    let mut bad_key = draft(&evidence, "Takeover");
    bad_key.claims[0].key = "Summary Claim".to_owned();
    let mut repeated_evidence = draft(&evidence, "Takeover");
    repeated_evidence.claims[1]
        .evidence
        .push(evidence[1].clone());
    let multiline_title = draft(&evidence, "Take\nover");
    let mut too_long = draft(&evidence, "Takeover");
    too_long.claims[0].text = "a".repeat(4_001);
    for invalid in [
        no_claims,
        uncited,
        repeated_key,
        bad_key,
        repeated_evidence,
        multiline_title,
        too_long,
    ] {
        assert_eq!(
            report_fault(save_report_draft(&pool, &candidate, &invalid, clock).await),
            ReportFault::InvalidDraft
        );
    }
    let mut borrowed = draft(&evidence, "Takeover");
    borrowed.claims[1].evidence = vec![foreign];
    assert_eq!(
        report_fault(save_report_draft(&pool, &candidate, &borrowed, clock).await),
        ReportFault::UnknownEvidence
    );
    let mut leaked = draft(&evidence, "Takeover");
    leaked.claims[1].text = format!(
        "Replay the session {}.{}.{}",
        "eyJhbGciOi", "eyJzdWIiOi", "c2lnbmF0dXJl"
    );
    assert!(matches!(
        report_fault(save_report_draft(&pool, &candidate, &leaked, clock).await),
        ReportFault::SecretLike(_)
    ));
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM report_drafts")
        .fetch_one(&pool)
        .await?;
    assert_eq!(rows, 0, "a refused draft left rows behind");

    let first = save_report_draft(&pool, &candidate, &draft(&evidence, "Takeover"), clock).await?;
    assert_eq!((first.revision, first.replayed), (1, false));
    let again = save_report_draft(&pool, &candidate, &draft(&evidence, "Takeover"), clock).await?;
    assert_eq!(
        again,
        storage::SavedDraft {
            replayed: true,
            ..first.clone()
        }
    );
    let second = save_report_draft(
        &pool,
        &candidate,
        &draft(&evidence, "Subdomain takeover"),
        clock,
    )
    .await?;
    assert_eq!(second.revision, 2);
    assert_ne!(second.blob_ref, first.blob_ref);

    let view = load_report(&pool, &candidate).await?;
    assert_eq!(view.revision, 2);
    assert_eq!(view.title, "Subdomain takeover");
    assert_eq!(view.asset_key, "a.example.test");
    assert_eq!(view.claims, draft(&evidence, "x").claims);
    let cited: Vec<_> = view
        .evidence
        .iter()
        .map(|e| e.evidence_id.clone())
        .collect();
    assert_eq!(cited, evidence);
    let sources: Vec<_> = view.evidence.iter().map(|e| e.source.as_str()).collect();
    assert_eq!(sources.len(), 2);
    assert!(view.submission_approval.is_none());
    Ok(())
}

#[tokio::test]
async fn the_submission_approval_holds_only_for_the_draft_it_named() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let (candidate, evidence) = validated(&pool).await?;
    assert_eq!(
        report_fault(load_report(&pool, &candidate).await),
        ReportFault::NoDraft
    );
    let gate = advance_candidate(&pool, &candidate, ReportReady, None, clock).await;
    assert!(matches!(
        gate,
        Err(StorageError::Finding(FindingFault::ReportGate))
    ));

    let first = save_report_draft(&pool, &candidate, &draft(&evidence, "Takeover"), clock).await?;
    let ready = advance_candidate(&pool, &candidate, ReportReady, None, clock).await?;
    assert_eq!(ready.report_id.as_deref(), Some(first.report_id.as_str()));
    // Evidence is frozen once a report is ready; drafts may still be revised.
    let late = observe(&pool, "lab", "a.example.test", "har", 30).await?;
    assert!(matches!(
        attach_evidence(&pool, cite(&candidate, &late, BLOB_B)).await,
        Err(StorageError::Finding(FindingFault::EvidenceFrozen))
    ));

    let planned = plan_transition(&pool, &candidate, HumanApprovedForSubmission, clock).await?;
    let stale = approval(
        &pool,
        &candidate,
        &planned.operation_hash,
        Approval::Consumed,
    )
    .await?;
    let revised = save_report_draft(
        &pool,
        &candidate,
        &draft(&evidence, "Revised takeover"),
        clock,
    )
    .await?;
    assert!(matches!(
        advance_candidate(
            &pool,
            &candidate,
            HumanApprovedForSubmission,
            Some(&stale),
            clock
        )
        .await,
        Err(StorageError::Finding(FindingFault::ApprovalMismatch))
    ));

    let replanned = plan_transition(&pool, &candidate, HumanApprovedForSubmission, clock).await?;
    assert_eq!(
        replanned.report_id.as_deref(),
        Some(revised.report_id.as_str())
    );
    assert_ne!(replanned.operation_hash, planned.operation_hash);
    let current = approval(
        &pool,
        &candidate,
        &replanned.operation_hash,
        Approval::Consumed,
    )
    .await?;
    advance_candidate(
        &pool,
        &candidate,
        HumanApprovedForSubmission,
        Some(&current),
        clock,
    )
    .await?;

    let view = load_report(&pool, &candidate).await?;
    assert_eq!(view.state, HumanApprovedForSubmission);
    assert_eq!(view.report_id, revised.report_id);
    assert_eq!(view.submission_approval.as_deref(), Some(current.as_str()));
    // Approved is final: there is no further step and no new draft.
    assert!(matches!(
        save_report_draft(&pool, &candidate, &draft(&evidence, "After"), clock).await,
        Err(StorageError::Report(ReportFault::NotValidated))
    ));
    Ok(())
}

#[tokio::test]
async fn sealed_drafts_cannot_be_edited_or_skipped_in_the_database() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let (candidate, evidence) = validated(&pool).await?;
    let first = save_report_draft(&pool, &candidate, &draft(&evidence, "Takeover"), clock).await?;
    let ready_plan = plan_transition(&pool, &candidate, ReportReady, clock).await?;
    let second = save_report_draft(&pool, &candidate, &draft(&evidence, "Second"), clock).await?;
    let blob = format!("blake3:{}", "4".repeat(64));

    let refused = [
        // Nothing may be added to, changed in or removed from a sealed draft.
        sqlx::query(
            "INSERT INTO report_claims (report_id, claim_key, position, section, text)
             VALUES (?, 'extra', 9, 'impact', 'An uncited claim.')",
        )
        .bind(&first.report_id)
        .execute(&pool)
        .await,
        sqlx::query(
            "INSERT INTO report_evidences (candidate_id, report_id, evidence_id, claim_key)
             VALUES (?, ?, ?, 'impact')",
        )
        .bind(&candidate)
        .bind(&first.report_id)
        .bind(&evidence[0])
        .execute(&pool)
        .await,
        sqlx::query("UPDATE report_claims SET text = 'changed' WHERE report_id = ?")
            .bind(&first.report_id)
            .execute(&pool)
            .await,
        sqlx::query("UPDATE report_headers SET title = 'changed' WHERE report_id = ?")
            .bind(&first.report_id)
            .execute(&pool)
            .await,
        sqlx::query("DELETE FROM report_evidences WHERE report_id = ?")
            .bind(&first.report_id)
            .execute(&pool)
            .await,
        sqlx::query("DELETE FROM report_seals WHERE report_id = ?")
            .bind(&second.report_id)
            .execute(&pool)
            .await,
        sqlx::query("DELETE FROM report_drafts WHERE id = ?")
            .bind(&second.report_id)
            .execute(&pool)
            .await,
        // Revisions are consecutive.
        sqlx::query(
            "INSERT INTO report_drafts (id, candidate_id, revision, redacted_blob_ref, created_at)
             VALUES ('skip', ?, 5, ?, 50)",
        )
        .bind(&candidate)
        .bind(&blob)
        .execute(&pool)
        .await,
        // The step planned over the first draft is not over the newest one.
        sqlx::query(
            "INSERT INTO candidate_transitions (
                 id, program_id, candidate_id, from_state, to_state, evidence_digest,
                 operation_hash, transitioned_at
             ) VALUES ('forced', 'lab', ?, 'human_validated', 'report_ready', ?, ?, 50)",
        )
        .bind(&candidate)
        .bind(&ready_plan.evidence_digest)
        .bind(&ready_plan.operation_hash)
        .execute(&pool)
        .await,
    ];
    for (index, result) in refused.iter().enumerate() {
        assert!(result.is_err(), "write {index} was accepted");
    }

    // A draft without a seal is not a draft a report step can use.
    sqlx::query(
        "INSERT INTO report_drafts (id, candidate_id, revision, redacted_blob_ref, created_at)
         VALUES ('unsealed', ?, 3, ?, 50)",
    )
    .bind(&candidate)
    .bind(&blob)
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO report_headers (report_id, title) VALUES ('unsealed', 'Unsealed')")
        .execute(&pool)
        .await?;
    sqlx::query(
        "INSERT INTO report_claims (report_id, claim_key, position, section, text)
         VALUES ('unsealed', 'bare', 0, 'impact', 'A claim without evidence.')",
    )
    .execute(&pool)
    .await?;
    let seal = sqlx::query(
        "INSERT INTO report_seals (report_id, claim_count, link_count) VALUES ('unsealed', 1, 1)",
    )
    .execute(&pool)
    .await;
    assert!(seal.is_err(), "a claim without evidence was sealed");
    assert!(matches!(
        advance_candidate(&pool, &candidate, ReportReady, None, clock).await,
        Err(StorageError::Finding(FindingFault::ReportGate))
    ));
    assert_eq!(
        report_fault(load_report(&pool, &candidate).await),
        ReportFault::NoDraft
    );
    Ok(())
}
