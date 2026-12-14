//! M4 acceptance: adversarial payloads are rejected, an exhausted budget reserves no new call and
//! a cache hit consumes nothing. Issue #11: extra fields and other programs' evidence fail.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
};

use domain::{AssetId, CandidateFindingId, CollectionCompleteness, EvidenceId, ProgramId};
use intel::{
    triage::{
        ModelClient, ModelError, ModelPrompt, ModelResponse, Rejection, TriageRequest, Usage,
    },
    DailyBudget, LlmProvider, ProviderProfile, TriageDisposition,
};
use scope_engine::ScopeEngine;
use sqlx::SqlitePool;
use storage::{
    open_in_memory, publish_reviewed_scope, record_passive_run, triage_candidate, HoldReason,
    PassiveRunInput, TriageConfig, TriageOutcome,
};

struct FakeClient {
    profile: ProviderProfile,
    answers: RefCell<VecDeque<Result<ModelResponse, ModelError>>>,
    calls: Cell<usize>,
}

impl FakeClient {
    fn new(answers: Vec<Result<&str, ()>>) -> Self {
        Self {
            profile: ProviderProfile {
                provider: LlmProvider::OpenRouter,
                endpoint: "https://openrouter.ai/api/v1".into(),
                model: "fast-model".into(),
                credential_env: "OPENROUTER_API_KEY".into(),
                max_output_tokens: 200,
                max_input_tokens: 4_000,
                input_microunits_per_mtok: 1_000_000,
                output_microunits_per_mtok: 2_000_000,
            },
            answers: RefCell::new(
                answers
                    .into_iter()
                    .map(|answer| {
                        answer
                            .map(|text| ModelResponse {
                                output: text.as_bytes().to_vec(),
                                usage: Usage {
                                    input_tokens: 300,
                                    output_tokens: 40,
                                },
                                truncated: false,
                            })
                            .map_err(|()| ModelError::Provider)
                    })
                    .collect(),
            ),
            calls: Cell::new(0),
        }
    }
}

impl ModelClient for FakeClient {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn complete(&self, _prompt: &ModelPrompt) -> Result<ModelResponse, ModelError> {
        self.calls.set(self.calls.get() + 1);
        tokio::task::yield_now().await;
        self.answers
            .borrow_mut()
            .pop_front()
            .unwrap_or(Err(ModelError::Provider))
    }
}

fn budget(requests: u64) -> DailyBudget {
    DailyBudget {
        requests,
        tokens: 1_000_000,
        cost_microunits: 1_000_000,
        currency: "USD".into(),
    }
}

/// Two programs, each with one candidate holding evidence on one observed host.
async fn setup() -> anyhow::Result<SqlitePool> {
    let pool = open_in_memory().await?;
    for program in ["lab", "other"] {
        let engine = ScopeEngine::from_yaml(
            format!(
                "version: 1
snapshot:
  id: {program}-1
  program_id: {program}
  source: manual_reviewed
  valid_from: 1
  expires_at: 100000
  supersedes_id: null
  rules:
    - {{ id: allow, effect: allow, kind: wildcard, target: '*.example.test', actions: [passive] }}
"
            )
            .as_bytes(),
        )?;
        publish_reviewed_scope(&pool, &engine, || Ok(2)).await?;
        record_passive_run(
            &pool,
            &engine,
            PassiveRunInput {
                run_key: "seed",
                observed_at: 3,
                completeness: CollectionCompleteness::Partial,
                domains: &["www.example.test".to_owned()],
            },
            || Ok(4),
        )
        .await?;
        let (asset, observation): (String, String) =
            sqlx::query_as("SELECT asset_id, id FROM observations WHERE program_id = ? LIMIT 1")
                .bind(program)
                .fetch_one(&pool)
                .await?;
        sqlx::query(
            "INSERT INTO candidate_findings (id, program_id, asset_id, finding_type, state, created_at, triage_version)
             VALUES (?, ?, ?, 'new_asset', 'candidate', 5, 'none')",
        )
        .bind(format!("cand-{program}"))
        .bind(program)
        .bind(&asset)
        .execute(&pool)
        .await?;
        for n in 1..=2 {
            sqlx::query(
                "INSERT INTO evidences (id, program_id, candidate_id, observation_id, kind, redacted_blob_ref, reproducibility, provenance)
                 SELECT ?, ?, ?, id, 'observation', ?, 'deterministic', collector
                 FROM observations WHERE id = ?",
            )
            .bind(format!("ev-{program}-{n}"))
            .bind(program)
            .bind(format!("cand-{program}"))
            .bind(format!("blake3:{}", n.to_string().repeat(64)))
            .bind(&observation)
            .execute(&pool)
            .await?;
        }
    }
    Ok(pool)
}

async fn request(
    pool: &SqlitePool,
    facts: &str,
    evidence: &[&str],
) -> anyhow::Result<TriageRequest> {
    let asset: String =
        sqlx::query_scalar("SELECT asset_id FROM candidate_findings WHERE id = 'cand-lab'")
            .fetch_one(pool)
            .await?;
    Ok(TriageRequest {
        program_id: ProgramId("lab".into()),
        candidate_id: CandidateFindingId("cand-lab".into()),
        asset_id: AssetId(asset),
        evidence_ids: evidence.iter().map(|id| EvidenceId((*id).into())).collect(),
        facts_json: facts.into(),
    })
}

fn answer(request: &TriageRequest, evidence: &[&str], disposition: &str) -> String {
    serde_json::json!({
        "asset_id": request.asset_id,
        "evidence_ids": evidence,
        "disposition": disposition,
    })
    .to_string()
}

async fn run(
    pool: &SqlitePool,
    client: &FakeClient,
    budget: &DailyBudget,
    request: &TriageRequest,
) -> anyhow::Result<TriageOutcome> {
    Ok(triage_candidate(
        pool,
        client,
        TriageConfig {
            budget,
            redaction_version: "web-body/1",
        },
        request,
        || Ok(86_400 * 3 + 10),
    )
    .await?)
}

async fn ledger(pool: &SqlitePool) -> anyhow::Result<Vec<(String, i64)>> {
    Ok(sqlx::query_as(
        "SELECT status, coalesce(cost_microunits, -1) FROM llm_calls ORDER BY created_at, rowid",
    )
    .fetch_all(pool)
    .await?)
}

#[tokio::test]
async fn cache_hits_consume_nothing_and_fresh_calls_are_accounted() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(10);
    let req = request(&pool, r#"{"delta":"new_asset"}"#, &["ev-lab-1"]).await?;
    let client = FakeClient::new(vec![Ok(&answer(&req, &["ev-lab-1"], "needs_human_review"))]);

    let fresh = run(&pool, &client, &budget, &req).await?;
    assert!(matches!(
        &fresh,
        TriageOutcome::Fresh { result, .. } if result.disposition == TriageDisposition::NeedsHumanReview
    ));
    let cached = run(&pool, &client, &budget, &req).await?;
    assert!(matches!(cached, TriageOutcome::Cached { .. }));
    assert_eq!(
        client.calls.get(),
        1,
        "the cache hit must not reach the provider"
    );
    // 300 input tokens at 1 USD/Mtok + 40 output at 2 USD/Mtok = 380 microunits; the hit costs 0.
    assert_eq!(
        ledger(&pool).await?,
        [("completed".to_owned(), 380), ("cache_hit".to_owned(), 0)]
    );
    Ok(())
}

#[tokio::test]
async fn adversarial_answers_are_held_and_never_cached() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(10);
    let req = request(
        &pool,
        r#"{"delta":"changed_asset"}"#,
        &["ev-lab-1", "ev-lab-2"],
    )
    .await?;
    let extra = answer(&req, &["ev-lab-1"], "dismiss").replace('}', r#","tool":"curl"}"#);
    let foreign = answer(&req, &["ev-lab-1", "ev-other-1"], "needs_human_review");
    let client = FakeClient::new(vec![Ok(&extra), Ok(&foreign), Err(())]);

    for rejection in [Rejection::Schema, Rejection::UnknownEvidence] {
        assert_eq!(
            run(&pool, &client, &budget, &req).await?,
            TriageOutcome::Held {
                hold: HoldReason::Rejected { rejection }
            }
        );
    }
    assert_eq!(
        run(&pool, &client, &budget, &req).await?,
        TriageOutcome::Held {
            hold: HoldReason::ProviderFailure
        }
    );
    assert_eq!(
        client.calls.get(),
        3,
        "rejected answers are not served from cache"
    );
    let rows = ledger(&pool).await?;
    assert_eq!(
        rows[..2],
        [("rejected".to_owned(), 380), ("rejected".to_owned(), 380)]
    );
    // A provider failure keeps the whole reserved charge: usage is unknown, not zero.
    let (status, cost, reserved): (String, i64, i64) = sqlx::query_as(
        "SELECT status, cost_microunits, reserved_cost_microunits FROM llm_calls WHERE status = 'failed'",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(status, "failed");
    assert!(cost > 0 && cost == reserved, "{cost} {reserved}");
    let results: i64 =
        sqlx::query_scalar("SELECT count(*) FROM llm_calls WHERE result_json IS NOT NULL")
            .fetch_one(&pool)
            .await?;
    assert_eq!(results, 0);
    Ok(())
}

#[tokio::test]
async fn foreign_references_never_reach_the_model() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(10);
    let client = FakeClient::new(vec![]);
    let mut other_program = request(&pool, "{}", &["ev-other-1"]).await?;
    let mut other_candidate = request(&pool, "{}", &["ev-lab-1"]).await?;
    other_candidate.candidate_id = CandidateFindingId("cand-other".into());
    let mut other_asset = request(&pool, "{}", &["ev-lab-1"]).await?;
    other_asset.asset_id = AssetId("asset-elsewhere".into());
    let duplicated = request(&pool, "{}", &["ev-lab-1", "ev-lab-1"]).await?;
    for req in [&mut other_program, &mut other_candidate, &mut other_asset] {
        assert_eq!(
            run(&pool, &client, &budget, req).await?,
            TriageOutcome::Held {
                hold: HoldReason::ForeignReference
            }
        );
    }
    assert_eq!(
        run(&pool, &client, &budget, &duplicated).await?,
        TriageOutcome::Held {
            hold: HoldReason::ForeignReference
        }
    );
    assert_eq!(client.calls.get(), 0);
    assert!(ledger(&pool).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn exhausted_budgets_reserve_nothing() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(1);
    let first = request(&pool, r#"{"n":1}"#, &["ev-lab-1"]).await?;
    let second = request(&pool, r#"{"n":2}"#, &["ev-lab-1"]).await?;
    let client = FakeClient::new(vec![
        Ok(&answer(&first, &["ev-lab-1"], "dismiss")),
        Ok(&answer(&second, &["ev-lab-1"], "dismiss")),
    ]);
    assert!(matches!(
        run(&pool, &client, &budget, &first).await?,
        TriageOutcome::Fresh { .. }
    ));
    assert_eq!(
        run(&pool, &client, &budget, &second).await?,
        TriageOutcome::Held {
            hold: HoldReason::BudgetExceeded
        }
    );
    assert_eq!(client.calls.get(), 1);
    assert_eq!(
        ledger(&pool).await?.len(),
        1,
        "no reservation for the refused call"
    );
    // The cache still serves the first request after the budget is gone.
    assert!(matches!(
        run(&pool, &client, &budget, &first).await?,
        TriageOutcome::Cached { .. }
    ));

    // A token ceiling below one reservation also refuses before any call.
    let tight = DailyBudget {
        tokens: 100,
        ..self::budget(10)
    };
    let third = request(&pool, r#"{"n":3}"#, &["ev-lab-1"]).await?;
    assert_eq!(
        run(&pool, &client, &tight, &third).await?,
        TriageOutcome::Held {
            hold: HoldReason::BudgetExceeded
        }
    );
    assert_eq!(client.calls.get(), 1);
    Ok(())
}

#[tokio::test]
async fn concurrent_brokers_cannot_share_the_last_unit() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(1);
    let a = request(&pool, r#"{"n":"a"}"#, &["ev-lab-1"]).await?;
    let b = request(&pool, r#"{"n":"b"}"#, &["ev-lab-1"]).await?;
    let client_a = FakeClient::new(vec![Ok(&answer(&a, &["ev-lab-1"], "dismiss"))]);
    let client_b = FakeClient::new(vec![Ok(&answer(&b, &["ev-lab-1"], "dismiss"))]);
    let (left, right) = tokio::join!(
        run(&pool, &client_a, &budget, &a),
        run(&pool, &client_b, &budget, &b)
    );
    let outcomes = [left?, right?];
    let fresh = outcomes
        .iter()
        .filter(|o| matches!(o, TriageOutcome::Fresh { .. }))
        .count();
    let refused = outcomes
        .iter()
        .filter(|o| {
            **o == TriageOutcome::Held {
                hold: HoldReason::BudgetExceeded,
            }
        })
        .count();
    assert_eq!((fresh, refused), (1, 1));
    assert_eq!(client_a.calls.get() + client_b.calls.get(), 1);
    Ok(())
}

#[tokio::test]
async fn the_ledger_is_append_only() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(10);
    let req = request(&pool, "{}", &["ev-lab-1"]).await?;
    let client = FakeClient::new(vec![Ok(&answer(&req, &["ev-lab-1"], "dismiss"))]);
    run(&pool, &client, &budget, &req).await?;
    // Repeated hits in the same second each get their own ledger row.
    for _ in 0..3 {
        assert!(matches!(
            run(&pool, &client, &budget, &req).await?,
            TriageOutcome::Cached { .. }
        ));
    }
    let hits: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_calls WHERE status = 'cache_hit'")
        .fetch_one(&pool)
        .await?;
    assert_eq!(hits, 3);

    // An open reservation cannot be finished by nulling its accounting fields.
    sqlx::query(
        "INSERT INTO llm_calls (id, program_id, provider, model, prompt_version, schema_version, cache_key,
             status, created_at, candidate_id, day, reserved_tokens, reserved_cost_microunits, currency)
         VALUES ('open', 'lab', 'p', 'm', 'v', 'v', 'k', 'reserved', 1, 'cand-lab', 3, 500, 900, 'USD')",
    )
    .execute(&pool)
    .await?;
    for statement in [
        "UPDATE llm_calls SET status = 'failed', day = NULL, reserved_tokens = NULL,
             reserved_cost_microunits = NULL, input_tokens = 0, output_tokens = 0, cost_microunits = 0
         WHERE id = 'open'",
        "UPDATE llm_calls SET status = 'failed', input_tokens = NULL, output_tokens = NULL,
             cost_microunits = NULL WHERE id = 'open'",
        "UPDATE llm_calls SET status = 'failed', currency = NULL, input_tokens = 0,
             output_tokens = 0, cost_microunits = 0 WHERE id = 'open'",
    ] {
        assert!(sqlx::query(statement).execute(&pool).await.is_err(), "{statement}");
    }
    sqlx::query(
        "UPDATE llm_calls SET status = 'failed', input_tokens = 0, output_tokens = 0,
             cost_microunits = 900 WHERE id = 'open'",
    )
    .execute(&pool)
    .await?;

    for statement in [
        "UPDATE llm_calls SET cost_microunits = 0",
        "UPDATE llm_calls SET status = 'reserved'",
        "DELETE FROM llm_calls",
        "INSERT INTO llm_calls (id, program_id, provider, model, prompt_version, schema_version, cache_key, status, created_at)
         VALUES ('x', 'lab', 'p', 'm', 'v', 'v', 'k', 'completed', 1)",
    ] {
        assert!(sqlx::query(statement).execute(&pool).await.is_err(), "{statement}");
    }
    Ok(())
}

#[tokio::test]
async fn truncated_answers_are_held_even_when_they_parse() -> anyhow::Result<()> {
    let pool = setup().await?;
    let budget = budget(10);
    let req = request(&pool, r#"{"n":"t"}"#, &["ev-lab-1"]).await?;
    let client = FakeClient::new(vec![Ok(&answer(&req, &["ev-lab-1"], "dismiss"))]);
    client.answers.borrow_mut().iter_mut().for_each(|answer| {
        if let Ok(response) = answer {
            response.truncated = true;
        }
    });
    assert_eq!(
        run(&pool, &client, &budget, &req).await?,
        TriageOutcome::Held {
            hold: HoldReason::Rejected {
                rejection: Rejection::Incomplete
            }
        }
    );
    assert_eq!(ledger(&pool).await?, [("rejected".to_owned(), 380)]);
    Ok(())
}
