//! Model triage broker over the call ledger (ADR 0004, ADR 0008). Order of operations:
//! repository check, cache, atomic budget reservation, provider call, output validation,
//! single finish. Any failure leaves the candidate for human review.

use domain::EvidenceId;
use intel::{
    triage::{
        build_prompt, cache_key, estimate_tokens, validate_output, ModelClient, Rejection,
        TriageRequest, Usage, TRIAGE_PROMPT_VERSION, TRIAGE_SCHEMA_VERSION,
    },
    DailyBudget, TriageResult,
};
use serde::Serialize;
use sqlx::SqlitePool;

use crate::{stable_id, StorageError};

const DAY_SECONDS: u64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "reason")]
pub enum HoldReason {
    /// The request referenced evidence outside the program, candidate or asset.
    ForeignReference,
    /// The prompt is larger than the profile's input ceiling.
    InputTooLarge,
    BudgetExceeded,
    ProviderFailure,
    Rejected {
        rejection: Rejection,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
pub enum TriageOutcome {
    /// Served from a completed call with the same content-addressed key; nothing was consumed.
    Cached { result: TriageResult },
    Fresh {
        result: TriageResult,
        call_id: String,
    },
    /// The candidate stays in human review.
    Held { hold: HoldReason },
}

/// Configuration of one broker run. Prices and ceilings come from the client's profile.
pub struct TriageConfig<'a> {
    pub budget: &'a DailyBudget,
    pub redaction_version: &'a str,
}

/// Every evidence ID must exist, belong to the program and hang off a candidate for this asset.
async fn references_belong(
    pool: &SqlitePool,
    request: &TriageRequest,
) -> Result<bool, StorageError> {
    let candidate: Option<String> = sqlx::query_scalar(
        "SELECT asset_id FROM candidate_findings WHERE id = ? AND program_id = ?",
    )
    .bind(&request.candidate_id.0)
    .bind(&request.program_id.0)
    .fetch_optional(pool)
    .await?;
    if candidate.as_deref() != Some(request.asset_id.0.as_str()) {
        return Ok(false);
    }
    for EvidenceId(evidence) in &request.evidence_ids {
        let owned: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM evidences WHERE id = ? AND program_id = ? AND candidate_id = ?",
        )
        .bind(evidence)
        .bind(&request.program_id.0)
        .bind(&request.candidate_id.0)
        .fetch_optional(pool)
        .await?;
        if owned.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

pub async fn triage_candidate(
    pool: &SqlitePool,
    client: &impl ModelClient,
    config: TriageConfig<'_>,
    request: &TriageRequest,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<TriageOutcome, StorageError> {
    let held = |hold| Ok(TriageOutcome::Held { hold });
    if request.validate().is_err() || !references_belong(pool, request).await? {
        return held(HoldReason::ForeignReference);
    }
    let profile = client.profile();
    let key = cache_key(request, profile, config.redaction_version);
    let program = &request.program_id.0;

    let cached: Option<String> = sqlx::query_scalar(
        "SELECT result_json FROM llm_calls
         WHERE program_id = ? AND cache_key = ? AND status = 'completed'
         ORDER BY finished_at DESC, id LIMIT 1",
    )
    .bind(program)
    .bind(&key)
    .fetch_optional(pool)
    .await?;
    if let Some(json) = cached {
        // Revalidate even our own record against today's request before serving it.
        if let Ok(result) = validate_output(json.as_bytes(), request) {
            let now = clock()?;
            sqlx::query(
                "INSERT INTO llm_calls (
                     id, program_id, provider, model, prompt_version, schema_version, cache_key,
                     status, created_at, candidate_id, day, input_tokens, output_tokens, cost_microunits, currency
                 ) VALUES ('cache-hit-' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?, 'cache_hit', ?, ?, ?, 0, 0, 0, ?)",
            )
            .bind(program)
            .bind(format!("{:?}", profile.provider))
            .bind(&profile.model)
            .bind(TRIAGE_PROMPT_VERSION)
            .bind(TRIAGE_SCHEMA_VERSION)
            .bind(&key)
            .bind(i64::try_from(now)?)
            .bind(&request.candidate_id.0)
            .bind(i64::try_from(now / DAY_SECONDS)?)
            .bind(&config.budget.currency)
            .execute(pool)
            .await?;
            return Ok(TriageOutcome::Cached { result });
        }
    }

    let prompt = build_prompt(request);
    if estimate_tokens(&prompt) > u64::from(profile.max_input_tokens) {
        return held(HoldReason::InputTooLarge);
    }
    let reserved_tokens = profile.reservation_tokens(&prompt);
    let reserved_cost = profile.cost_microunits(Usage {
        input_tokens: estimate_tokens(&prompt),
        output_tokens: u64::from(profile.max_output_tokens),
    });

    // Reserve under the write lock: concurrent brokers cannot both take the last unit.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = clock()?;
    let day = i64::try_from(now / DAY_SECONDS)?;
    let (requests, tokens, cost): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*),
                coalesce(sum(CASE status WHEN 'reserved' THEN reserved_tokens
                         ELSE coalesce(input_tokens, 0) + coalesce(output_tokens, 0) END), 0),
                coalesce(sum(CASE status WHEN 'reserved' THEN reserved_cost_microunits
                         ELSE coalesce(cost_microunits, 0) END), 0)
         FROM llm_calls WHERE program_id = ? AND day = ? AND status <> 'cache_hit'",
    )
    .bind(program)
    .bind(day)
    .fetch_one(&mut *tx)
    .await?;
    let budget = config.budget;
    let fits = u64::try_from(requests)? < budget.requests
        && u64::try_from(tokens)?.saturating_add(reserved_tokens) <= budget.tokens
        && u64::try_from(cost)?.saturating_add(reserved_cost) <= budget.cost_microunits;
    if !fits {
        tx.rollback().await?;
        return held(HoldReason::BudgetExceeded);
    }
    let call_id = stable_id(
        "llm-call",
        &[program, &key, &now.to_string(), &requests.to_string()],
    );
    sqlx::query(
        "INSERT INTO llm_calls (
             id, program_id, provider, model, prompt_version, schema_version, cache_key, status,
             created_at, candidate_id, day, reserved_tokens, reserved_cost_microunits, currency
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&call_id)
    .bind(program)
    .bind(format!("{:?}", profile.provider))
    .bind(&profile.model)
    .bind(TRIAGE_PROMPT_VERSION)
    .bind(TRIAGE_SCHEMA_VERSION)
    .bind(&key)
    .bind(i64::try_from(now)?)
    .bind(&request.candidate_id.0)
    .bind(day)
    .bind(i64::try_from(reserved_tokens)?)
    .bind(i64::try_from(reserved_cost)?)
    .bind(&budget.currency)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // The provider call happens outside any transaction.
    let response = client.complete(&prompt).await;
    let (status, usage, result, outcome) = match response {
        // The provider may have consumed the request before failing: keep the reserved charge.
        Err(_) => (
            "failed",
            Usage {
                input_tokens: estimate_tokens(&prompt),
                output_tokens: u64::from(profile.max_output_tokens),
            },
            None,
            TriageOutcome::Held {
                hold: HoldReason::ProviderFailure,
            },
        ),
        Ok(response) if response.truncated => (
            "rejected",
            response.usage,
            None,
            TriageOutcome::Held {
                hold: HoldReason::Rejected {
                    rejection: Rejection::Incomplete,
                },
            },
        ),
        Ok(response) => match validate_output(&response.output, request) {
            Ok(result) => (
                "completed",
                response.usage,
                Some(result.clone()),
                TriageOutcome::Fresh {
                    result,
                    call_id: call_id.clone(),
                },
            ),
            Err(rejection) => (
                "rejected",
                response.usage,
                None,
                TriageOutcome::Held {
                    hold: HoldReason::Rejected { rejection },
                },
            ),
        },
    };
    let result_json = result.as_ref().map(serde_json::to_string).transpose()?;
    let outcome_label = match &outcome {
        TriageOutcome::Held { hold } => serde_json::to_string(hold)?,
        _ => "{\"reason\":\"none\"}".to_owned(),
    };
    let finished = sqlx::query(
        "UPDATE llm_calls SET status = ?, finished_at = ?, input_tokens = ?, output_tokens = ?,
             cost_microunits = ?, result_json = ?, outcome = ?
         WHERE id = ? AND status = 'reserved'",
    )
    .bind(status)
    .bind(i64::try_from(clock()?)?)
    .bind(i64::try_from(usage.input_tokens)?)
    .bind(i64::try_from(usage.output_tokens)?)
    .bind(i64::try_from(profile.cost_microunits(usage))?)
    .bind(result_json)
    .bind(outcome_label)
    .bind(&call_id)
    .execute(pool)
    .await?
    .rows_affected();
    if finished != 1 {
        return Err(StorageError::Metadata);
    }
    Ok(outcome)
}
