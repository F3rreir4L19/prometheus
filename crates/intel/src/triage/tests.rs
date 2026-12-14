use domain::{AssetId, CandidateFindingId, EvidenceId, ProgramId};

use super::*;
use crate::{LlmProvider, TriageDisposition};

fn request() -> TriageRequest {
    TriageRequest {
        program_id: ProgramId("lab".into()),
        candidate_id: CandidateFindingId("cand-1".into()),
        asset_id: AssetId("asset-1".into()),
        evidence_ids: vec![EvidenceId("ev-1".into()), EvidenceId("ev-2".into())],
        facts_json: r#"{"delta":"new_asset","route_shape":"https://app.acme.test /login"}"#.into(),
    }
}

fn profile() -> ProviderProfile {
    ProviderProfile {
        provider: LlmProvider::OpenRouter,
        endpoint: "https://openrouter.ai/api/v1".into(),
        model: "fast-model".into(),
        credential_env: "OPENROUTER_API_KEY".into(),
        max_output_tokens: 300,
        max_input_tokens: 4_000,
        input_microunits_per_mtok: 150_000,
        output_microunits_per_mtok: 600_000,
    }
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/triage")
            .join(name),
    )
    .expect("fixture")
}

#[test]
fn adversarial_outputs_are_rejected() {
    let request = request();
    for (name, rejection) in [
        ("extra-field.json", Rejection::Schema),
        ("foreign-evidence.json", Rejection::UnknownEvidence),
        ("other-asset.json", Rejection::ForeignAsset),
        ("escalated-disposition.json", Rejection::Schema),
        ("duplicate-evidence.json", Rejection::DuplicateEvidence),
        ("missing-field.json", Rejection::Schema),
        ("wrong-types.json", Rejection::Schema),
        ("prose-wrapped.txt", Rejection::NotJson),
        ("array.json", Rejection::Schema),
        ("duplicate-key.json", Rejection::Schema),
    ] {
        assert_eq!(
            validate_output(&fixture(name), &request),
            Err(rejection),
            "{name}"
        );
    }
    let oversized = format!(
        r#"{{"asset_id":"asset-1","evidence_ids":[],"disposition":"dismiss","pad":"{}"}}"#,
        "x".repeat(MAX_MODEL_OUTPUT_BYTES)
    );
    assert_eq!(
        validate_output(oversized.as_bytes(), &request),
        Err(Rejection::TooLarge)
    );
}

#[test]
fn valid_outputs_reference_only_the_request() {
    let request = request();
    let result = validate_output(&fixture("valid.json"), &request).unwrap();
    assert_eq!(result.disposition, TriageDisposition::NeedsHumanReview);
    assert_eq!(result.evidence_ids.len(), 2);
    let dismiss = validate_output(&fixture("valid-dismiss.json"), &request).unwrap();
    assert_eq!(dismiss.disposition, TriageDisposition::Dismiss);
}

#[test]
fn requests_are_bounded_and_distinct() {
    let mut bad = request();
    bad.facts_json = "[1,2]".into();
    assert_eq!(bad.validate(), Err(RequestError::InvalidFacts));
    bad.facts_json = format!(r#"{{"x":"{}"}}"#, "a".repeat(MAX_FACTS_BYTES));
    assert_eq!(bad.validate(), Err(RequestError::InvalidFacts));
    let mut duplicated = request();
    duplicated.evidence_ids.push(EvidenceId("ev-1".into()));
    assert_eq!(duplicated.validate(), Err(RequestError::InvalidEvidence));
    assert_eq!(request().validate(), Ok(()));
}

#[test]
fn prompt_marks_facts_as_data_and_carries_the_closed_schema() {
    let prompt = build_prompt(&request());
    assert!(prompt.system.contains("untrusted data"));
    let user: serde_json::Value = serde_json::from_str(&prompt.user).unwrap();
    assert!(
        user["facts"].is_string(),
        "facts travel as an opaque string"
    );
    assert_eq!(prompt.schema["additionalProperties"], false);
    let dispositions = prompt.schema.to_string();
    assert!(dispositions.contains("needs_human_review") && !dispositions.contains("approved"));
}

#[test]
fn cache_key_changes_with_every_input_and_version() {
    let base = cache_key(&request(), &profile(), "web-body/1");
    assert_eq!(base, cache_key(&request(), &profile(), "web-body/1"));
    let mut reordered = request();
    reordered.evidence_ids.reverse();
    assert_eq!(base, cache_key(&reordered, &profile(), "web-body/1"));

    let mut other_program = request();
    other_program.program_id = ProgramId("other".into());
    let mut other_facts = request();
    other_facts.facts_json = r#"{"delta":"changed_asset"}"#.into();
    let mut other_model = profile();
    other_model.model = "advanced-model".into();
    for key in [
        cache_key(&other_program, &profile(), "web-body/1"),
        cache_key(&other_facts, &profile(), "web-body/1"),
        cache_key(&request(), &other_model, "web-body/1"),
        cache_key(&request(), &profile(), "web-body/2"),
    ] {
        assert_ne!(key, base);
    }
    // Credentials are not part of the identity.
    let mut other_credential = profile();
    other_credential.credential_env = "OTHER_KEY".into();
    assert_eq!(base, cache_key(&request(), &other_credential, "web-body/1"));
}

#[test]
fn costs_round_up_and_reservations_cover_the_output_ceiling() {
    let profile = profile();
    assert_eq!(
        profile.cost_microunits(Usage {
            input_tokens: 1_000,
            output_tokens: 100
        }),
        210
    );
    assert_eq!(
        profile.cost_microunits(Usage {
            input_tokens: 1,
            output_tokens: 0
        }),
        1
    );
    let prompt = build_prompt(&request());
    assert!(profile.reservation_tokens(&prompt) > 300);
}

#[test]
fn provider_schema_is_closed_and_matches_the_validator() {
    let schema = provider_schema();
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"].as_array().map(Vec::len), Some(3));
    let enum_values = schema["properties"]["disposition"]["enum"].to_string();
    for disposition in ["dismiss", "needs_evidence", "needs_human_review"] {
        let output =
            format!(r#"{{"asset_id":"asset-1","evidence_ids":[],"disposition":"{disposition}"}}"#);
        assert!(validate_output(output.as_bytes(), &request()).is_ok());
        assert!(enum_values.contains(disposition));
    }
}
