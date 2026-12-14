mod support;

use domain::TriageState::{self, *};
use sqlx::SqlitePool;
use storage::{
    advance_candidate, attach_evidence, calibration_report, dashboard_metrics, open_candidate,
    plan_transition, record_disposition, record_verdict, CalibrationFault, CandidateInput,
    Disposition, FindingFault, Rate, StorageError, Verdict,
};
use support::*;

fn calibration_fault<T: std::fmt::Debug>(result: Result<T, StorageError>) -> CalibrationFault {
    match result {
        Err(StorageError::Calibration(fault)) => fault,
        other => panic!("expected a calibration fault, got {other:?}"),
    }
}

async fn approve(pool: &SqlitePool, candidate: &str, to: TriageState) -> anyhow::Result<()> {
    let plan = plan_transition(pool, candidate, to, clock).await?;
    let id = approval(pool, candidate, &plan.operation_hash, Approval::Consumed).await?;
    advance_candidate(pool, candidate, to, Some(&id), clock).await?;
    Ok(())
}

/// Another candidate on `b.example.test`, still at `candidate`.
async fn fresh(pool: &SqlitePool, finding_type: &str) -> anyhow::Result<String> {
    Ok(open_candidate(
        pool,
        CandidateInput {
            program_id: "lab",
            asset_kind: "host",
            asset_key: "b.example.test",
            finding_type,
            triage_version: "rules-1",
        },
        clock,
    )
    .await?
    .candidate_id)
}

async fn dispose(
    pool: &SqlitePool,
    candidate: &str,
    analyzer: &str,
    disposition: Disposition,
) -> anyhow::Result<()> {
    record_disposition(pool, candidate, analyzer, disposition, clock).await?;
    Ok(())
}

#[tokio::test]
async fn the_report_compares_dispositions_with_verdicts() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let real = reviewable(&pool).await?;
    let noise = fresh(&pool, "open-redirect").await?;
    let echo = fresh(&pool, "reflected-header").await?;
    let waiting = fresh(&pool, "exposed-debug").await?;

    dispose(&pool, &real, "rules-1", Disposition::Dismiss).await?;
    dispose(&pool, &noise, "rules-1", Disposition::Dismiss).await?;
    dispose(&pool, &echo, "rules-1", Disposition::Dismiss).await?;
    dispose(&pool, &waiting, "rules-1", Disposition::NeedsEvidence).await?;
    dispose(&pool, &real, "model-a", Disposition::NeedsHumanReview).await?;
    dispose(&pool, &noise, "model-a", Disposition::NeedsHumanReview).await?;

    approve(&pool, &real, ApprovedForValidation).await?;
    approve(&pool, &real, HumanValidated).await?;
    record_verdict(&pool, &real, "reviewer-1", Verdict::Valid, clock).await?;
    record_verdict(&pool, &noise, "reviewer-1", Verdict::Invalid, clock).await?;
    record_verdict(&pool, &echo, "reviewer-1", Verdict::Invalid, clock).await?;

    let report = calibration_report(&pool, None).await?;
    let names: Vec<&str> = report
        .analyzers
        .iter()
        .map(|a| a.analyzer.as_str())
        .collect();
    assert_eq!(names, ["model-a", "rules-1"]);

    let model = &report.analyzers[0];
    assert_eq!((model.recorded, model.judged), (2, 2));
    assert_eq!(model.false_dismissals, 0);
    assert_eq!(model.escalation_precision, Rate { hits: 1, of: 2 });
    assert_eq!(model.dismissal_precision, Rate { hits: 0, of: 0 });
    assert_eq!(model.agreement, Rate { hits: 1, of: 2 });

    let rules = &report.analyzers[1];
    assert_eq!((rules.recorded, rules.judged), (4, 3));
    assert_eq!(
        rules.false_dismissals, 1,
        "the validated finding was dismissed"
    );
    assert_eq!(rules.dismissal_precision, Rate { hits: 2, of: 3 });
    assert_eq!(rules.agreement, Rate { hits: 2, of: 3 });
    let rows: Vec<(&str, u64, u64, u64)> = rules
        .matrix
        .iter()
        .map(|row| {
            (
                row.disposition.as_str(),
                row.valid,
                row.invalid,
                row.pending,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("dismiss", 1, 2, 0),
            ("needs_evidence", 0, 0, 1),
            ("needs_human_review", 0, 0, 0)
        ]
    );
    assert!(!rules.sufficient_sample && report.min_sample == 30);

    let json = serde_json::to_string(&report)?;
    for private in ["example.test", "open-redirect", "reviewer-1", real.as_str()] {
        assert!(!json.contains(private), "{private} reached the report");
    }
    assert!(calibration_report(&pool, Some("other"))
        .await?
        .analyzers
        .is_empty());
    assert_eq!(
        calibration_fault(calibration_report(&pool, Some("Not Valid")).await),
        CalibrationFault::InvalidInput
    );
    Ok(())
}

#[tokio::test]
async fn judgement_follows_the_analysis_and_the_approved_validation() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let real = reviewable(&pool).await?;
    let noise = fresh(&pool, "open-redirect").await?;

    for (candidate, analyzer) in [("short", "rules-1"), (real.as_str(), "Rules 1")] {
        assert_eq!(
            calibration_fault(
                record_disposition(&pool, candidate, analyzer, Disposition::Dismiss, clock).await
            ),
            CalibrationFault::InvalidInput
        );
    }
    let unknown = "0".repeat(64);
    assert_eq!(
        calibration_fault(
            record_verdict(&pool, &unknown, "reviewer-1", Verdict::Invalid, clock).await
        ),
        CalibrationFault::UnknownCandidate
    );

    let first = record_disposition(&pool, &noise, "rules-1", Disposition::Dismiss, clock).await?;
    let again = record_disposition(&pool, &noise, "rules-1", Disposition::Dismiss, clock).await?;
    assert!(!first.replayed && again.replayed && first.disposition_id == again.disposition_id);
    assert_eq!(
        calibration_fault(
            record_disposition(&pool, &noise, "rules-1", Disposition::NeedsEvidence, clock).await
        ),
        CalibrationFault::DispositionConflict
    );

    assert_eq!(
        calibration_fault(record_verdict(&pool, &real, "reviewer-1", Verdict::Valid, clock).await),
        CalibrationFault::NotValidated
    );
    let judged = record_verdict(&pool, &noise, "reviewer-1", Verdict::Invalid, clock).await?;
    let replay = record_verdict(&pool, &noise, "reviewer-1", Verdict::Invalid, clock).await?;
    assert!(!judged.replayed && replay.replayed);
    for (reviewer, verdict) in [
        ("reviewer-2", Verdict::Invalid),
        ("reviewer-1", Verdict::Valid),
    ] {
        assert_eq!(
            calibration_fault(record_verdict(&pool, &noise, reviewer, verdict, clock).await),
            CalibrationFault::VerdictConflict
        );
    }
    assert_eq!(
        calibration_fault(
            record_disposition(&pool, &noise, "model-a", Disposition::Dismiss, clock).await
        ),
        CalibrationFault::AlreadyJudged
    );

    approve(&pool, &real, ApprovedForValidation).await?;
    approve(&pool, &real, HumanValidated).await?;
    assert_eq!(
        calibration_fault(
            record_disposition(&pool, &real, "rules-1", Disposition::Dismiss, clock).await
        ),
        CalibrationFault::AlreadyJudged,
        "a validated candidate is already judged"
    );
    assert_eq!(
        calibration_fault(
            record_verdict(&pool, &real, "reviewer-1", Verdict::Invalid, clock).await
        ),
        CalibrationFault::AlreadyValidated
    );
    record_verdict(&pool, &real, "reviewer-1", Verdict::Valid, clock).await?;
    Ok(())
}

#[tokio::test]
async fn an_invalid_verdict_closes_the_candidate() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = open(&pool, "lab", "a.example.test").await?;
    let local = observation_of(&pool, "lab", "a.example.test", "local_inventory").await?;
    let katana = observe(&pool, "lab", "a.example.test", "katana", 20).await?;
    attach_evidence(&pool, cite(&candidate, &local, BLOB_A)).await?;
    attach_evidence(&pool, cite(&candidate, &katana, BLOB_B)).await?;
    record_verdict(&pool, &candidate, "reviewer-1", Verdict::Invalid, clock).await?;

    match advance_candidate(&pool, &candidate, EvidenceComplete, None, clock).await {
        Err(StorageError::Finding(FindingFault::JudgedInvalid)) => {}
        other => panic!("an invalid candidate advanced: {other:?}"),
    }
    // The database refuses the step on its own, too.
    let forced = sqlx::query(
        "INSERT INTO candidate_transitions (
             id, program_id, candidate_id, from_state, to_state, evidence_digest,
             operation_hash, approval_id, transitioned_at
         ) VALUES ('forced', 'lab', ?, 'candidate', 'evidence_complete', ?, ?, NULL, 50)",
    )
    .bind(&candidate)
    .bind("0".repeat(64))
    .bind("1".repeat(64))
    .execute(&pool)
    .await;
    assert!(forced
        .err()
        .is_some_and(|error| error.to_string().contains("judged invalid")));
    Ok(())
}

#[tokio::test]
async fn the_database_keeps_the_order_and_the_record() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let real = reviewable(&pool).await?;
    let noise = fresh(&pool, "open-redirect").await?;
    record_disposition(&pool, &noise, "rules-1", Disposition::Dismiss, clock).await?;
    record_verdict(&pool, &noise, "reviewer-1", Verdict::Invalid, clock).await?;

    let refused = |result: Result<_, sqlx::Error>, message: &str| match result {
        Err(error) => assert!(error.to_string().contains(message), "{error}"),
        Ok(_) => panic!("the database accepted: {message}"),
    };
    refused(
        sqlx::query(
            "INSERT INTO analysis_dispositions VALUES (?, 'lab', ?, 'model-a', 'dismiss', 50)",
        )
        .bind("d".repeat(64))
        .bind(&noise)
        .execute(&pool)
        .await,
        "before the human verdict",
    );
    refused(
        sqlx::query("INSERT INTO human_verdicts VALUES (?, 'lab', 'reviewer-1', 'valid', 50)")
            .bind(&real)
            .execute(&pool)
            .await,
        "approved human validation",
    );
    refused(
        sqlx::query("UPDATE human_verdicts SET verdict = 'valid'")
            .execute(&pool)
            .await,
        "append-only",
    );
    refused(
        sqlx::query("DELETE FROM human_verdicts")
            .execute(&pool)
            .await,
        "append-only",
    );
    refused(
        sqlx::query("UPDATE analysis_dispositions SET disposition = 'needs_human_review'")
            .execute(&pool)
            .await,
        "append-only",
    );
    refused(
        sqlx::query("DELETE FROM analysis_dispositions")
            .execute(&pool)
            .await,
        "append-only",
    );

    approve(&pool, &real, ApprovedForValidation).await?;
    approve(&pool, &real, HumanValidated).await?;
    refused(
        sqlx::query("INSERT INTO human_verdicts VALUES (?, 'lab', 'reviewer-1', 'invalid', 50)")
            .bind(&real)
            .execute(&pool)
            .await,
        "cannot be judged invalid",
    );
    refused(
        sqlx::query(
            "INSERT INTO analysis_dispositions VALUES (?, 'lab', ?, 'model-a', 'dismiss', 50)",
        )
        .bind("e".repeat(64))
        .bind(&real)
        .execute(&pool)
        .await,
        "before the human verdict",
    );
    Ok(())
}

#[tokio::test]
async fn a_closed_candidate_leaves_the_review_queue() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    let candidate = reviewable(&pool).await?;
    let before = dashboard_metrics(&pool, 1_000, 7).await?;
    assert_eq!(before.programs[0].review_backlog, 1);
    assert!(before.programs[0].oldest_review_wait_seconds.is_some());

    record_verdict(&pool, &candidate, "reviewer-1", Verdict::Invalid, clock).await?;
    let after = dashboard_metrics(&pool, 1_000, 7).await?;
    let program = &after.programs[0];
    assert_eq!(program.review_backlog, 0);
    assert_eq!(program.oldest_review_wait_seconds, None);
    assert_eq!(program.closed_invalid, 1);
    assert!(program.states.iter().all(|state| state.count == 0));
    assert_eq!(program.candidates, 1, "the candidate still exists");
    Ok(())
}
