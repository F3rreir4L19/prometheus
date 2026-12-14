mod support;

use domain::TriageState::*;
use sqlx::SqlitePool;
use storage::{
    advance_candidate, dashboard_metrics, plan_transition, save_report_draft, ClaimSection,
    DraftClaim, ReportDraft, StorageError,
};
use support::*;

const DAY: u64 = 86_400;

async fn approve(
    pool: &SqlitePool,
    candidate: &str,
    to: domain::TriageState,
) -> anyhow::Result<()> {
    let plan = plan_transition(pool, candidate, to, clock).await?;
    let id = approval(pool, candidate, &plan.operation_hash, Approval::Consumed).await?;
    advance_candidate(pool, candidate, to, Some(&id), clock).await?;
    Ok(())
}

#[tokio::test]
async fn the_dashboard_counts_without_naming_targets() -> anyhow::Result<()> {
    let pool = lab("lab").await?;
    // One candidate waiting for review, one carried to report_ready, one with a single source.
    let waiting = reviewable(&pool).await?;
    let reported = open(&pool, "lab", "b.example.test").await?;
    let b_local = observation_of(&pool, "lab", "b.example.test", "local_inventory").await?;
    let b_katana = observe(&pool, "lab", "b.example.test", "katana", 30).await?;
    let first = storage::attach_evidence(&pool, cite(&reported, &b_local, BLOB_A)).await?;
    storage::attach_evidence(&pool, cite(&reported, &b_katana, BLOB_B)).await?;
    advance_candidate(&pool, &reported, EvidenceComplete, None, clock).await?;
    advance_candidate(&pool, &reported, HumanReviewRequired, None, clock).await?;
    approve(&pool, &reported, ApprovedForValidation).await?;
    approve(&pool, &reported, HumanValidated).await?;
    let draft = ReportDraft {
        title: "Takeover of b.example.test".to_owned(),
        claims: vec![DraftClaim {
            key: "summary".to_owned(),
            section: ClaimSection::Summary,
            text: "b.example.test is unclaimed.".to_owned(),
            evidence: vec![first.evidence_id],
        }],
    };
    save_report_draft(&pool, &reported, &draft, clock).await?;
    advance_candidate(&pool, &reported, ReportReady, None, clock).await?;
    let lone = open(&pool, "Other_Program", "a.example.test").await;
    assert!(lone.is_err(), "the other program has no assets yet");
    sqlx::query(
        "INSERT INTO llm_calls (id, program_id, provider, model, prompt_version, schema_version,
                                cache_key, status, created_at, input_tokens, output_tokens,
                                cost_microunits, currency)
         VALUES ('call-1', 'lab', 'synthetic', 'model', 'p1', 's1', 'k1', 'reserved', 40, 100,
                 20, 1500, 'USD'),
                ('call-old', 'lab', 'synthetic', 'model', 'p1', 's1', 'k2', 'reserved', 1, 1, 1,
                 1, 'USD')",
    )
    .execute(&pool)
    .await?;
    // The ledger (ADR 0008) finishes a reserved call exactly once.
    sqlx::query("UPDATE llm_calls SET status = 'completed', result_json = '{}'")
        .execute(&pool)
        .await?;

    let now = NOW + 2 * DAY;
    let metrics = dashboard_metrics(&pool, now, 1).await?;
    assert_eq!(metrics.window_start, now - DAY);
    let lab = &metrics.programs[0];
    assert_eq!(lab.program_id, "lab");
    // The scope revision of the fixture expires at 100.
    assert!(!lab.scope_active);
    assert_eq!(lab.scope_expires_at, Some(100));
    assert_eq!((lab.assets, lab.candidates, lab.corroborated), (2, 2, 2));
    assert_eq!(
        lab.observations_in_window, 0,
        "all observations are older than a day"
    );
    let states: Vec<(&str, u64)> = lab
        .states
        .iter()
        .map(|s| (s.state.as_str(), s.count))
        .collect();
    assert_eq!(
        states,
        [
            ("candidate", 0),
            ("evidence_complete", 0),
            ("human_review_required", 1),
            ("approved_for_validation", 0),
            ("human_validated", 0),
            ("report_ready", 1),
            ("human_approved_for_submission", 0),
        ]
    );
    assert_eq!(lab.review_backlog, 1);
    assert_eq!(lab.oldest_review_wait_seconds, Some(2 * DAY));
    assert_eq!((lab.drafts, lab.awaiting_submission_approval), (1, 1));

    // A window wide enough to hold the fixture's times.
    let wide = dashboard_metrics(&pool, NOW, 7).await?;
    assert!(wide.programs[0].scope_active);
    assert!(wide.programs[0].observations_in_window >= 4);
    let collectors: Vec<(&str, u64, u64)> = wide
        .collectors
        .iter()
        .map(|c| {
            (
                c.collector.as_str(),
                c.runs_in_window,
                c.complete_runs_in_window,
            )
        })
        .collect();
    assert_eq!(collectors, [("katana", 0, 0), ("local_inventory", 1, 1)]);
    assert_eq!(wide.collectors[0].last_observed_at, Some(30));
    assert_eq!(
        (
            wide.approvals.consumed,
            wide.approvals.pending,
            wide.approvals.expired
        ),
        (2, 0, 0)
    );
    let spend = &wide.model_spend[0];
    assert_eq!(
        (
            spend.currency.as_str(),
            spend.calls,
            spend.input_tokens,
            spend.cost_microunits
        ),
        ("USD", 2, 101, 1501)
    );
    // The window starts a day before `now`: the call at 1 falls out, the one at 40 stays.
    let cut = dashboard_metrics(&pool, 40 + DAY, 1).await?;
    assert_eq!(cut.model_spend[0].calls, 1);
    assert!(wide.database.bytes > 0);

    // Hosts, titles and claims never reach the figures.
    let json = serde_json::to_string(&wide)?;
    for private in ["example.test", "Takeover", "unclaimed", &waiting, &reported] {
        assert!(!json.contains(private), "{private} leaked into the metrics");
    }
    for days in [0, 366] {
        assert!(matches!(
            dashboard_metrics(&pool, NOW, days).await,
            Err(StorageError::InvalidWindow)
        ));
    }
    Ok(())
}
