//! Acceptance for issues #7, #8 and #9: one synthetic fixture per platform covering inclusion,
//! exclusion, gaps, unknown fields and validity. Unknown always stays blocked.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use domain::{Action, Decision, PlatformKind, ProgramId, ScopeSnapshotId};
use scope_engine::{
    platform::{
        import_platform_payload, PlatformImport, PlatformImportError, PlatformImportOptions,
    },
    ScopeEngine,
};

const H1: &[u8] = include_bytes!("../../../examples/platforms/hackerone-structured-scopes.json");
const BUGCROWD: &[u8] =
    include_bytes!("../../../examples/platforms/bugcrowd-engagement-scope.json");
const INTIGRITI: &[u8] = include_bytes!("../../../examples/platforms/intigriti-domains.json");
const NOW: u64 = 1_000;

fn options(platform: PlatformKind) -> PlatformImportOptions {
    PlatformImportOptions {
        platform,
        program_id: ProgramId("acme".into()),
        snapshot_id: ScopeSnapshotId("acme-1".into()),
        external_program_id: "acme".into(),
        origin: "fixture".into(),
        valid_from: NOW,
        expires_at: NOW + 86_400,
        supersedes_id: None,
        accept_unresolved_exclusions: false,
    }
}

fn import(platform: PlatformKind, raw: &[u8]) -> PlatformImport {
    import_platform_payload(raw, options(platform)).unwrap()
}

fn decide(import: &PlatformImport, action: Action, target: &str) -> Decision {
    let engine = &import.engine;
    engine
        .evaluate(engine.snapshot_id(), NOW + 1, action, target)
        .decision
}

#[test]
fn hackerone_preserves_inclusion_exclusion_and_authenticated_origin() {
    let import = import_platform_payload(
        H1,
        PlatformImportOptions {
            origin: "api:v1/hackers/programs/acme/structured_scopes".into(),
            ..options(PlatformKind::HackerOne)
        },
    )
    .unwrap();

    assert_eq!(
        decide(&import, Action::Http, "api.acme.test"),
        Decision::Allow
    );
    assert_eq!(
        decide(&import, Action::Http, "payments.acme.test"),
        Decision::Deny
    );
    assert_eq!(
        decide(&import, Action::Http, "https://portal.acme.test/api/v1"),
        Decision::Allow
    );
    assert_eq!(decide(&import, Action::Http, "192.0.2.10"), Decision::Allow);
    assert_eq!(
        decide(&import, Action::Http, "192.0.2.200"),
        Decision::Unknown
    );
    assert_eq!(
        decide(&import, Action::Http, "test.acme.mobile"),
        Decision::Unknown
    );
    // Platform inclusions never grant intrusive actions by themselves.
    assert_eq!(
        decide(&import, Action::SafeScan, "api.acme.test"),
        Decision::Unknown
    );
    assert_eq!(
        decide(&import, Action::Crawl, "https://portal.acme.test/api"),
        Decision::Unknown
    );
    assert_eq!(import.audit.allowed_rules, 3);
    assert_eq!(import.audit.denied_rules, 1);
    assert_eq!(import.audit.held_inclusions, 2);

    // The normalized document reloads unchanged and names its origin and payload digest.
    let reloaded = ScopeEngine::from_yaml(&import.document).unwrap();
    assert_eq!(reloaded.source_hash(), import.engine.source_hash());
    let platform = reloaded.snapshot().platform.as_ref().unwrap();
    assert_eq!(platform.kind, PlatformKind::HackerOne);
    assert_eq!(platform.external_program_id, "acme");
    assert_eq!(
        platform.origin,
        "api:v1/hackers/programs/acme/structured_scopes"
    );
    assert_eq!(platform.payload_blake3, blake3_hex(H1));
    assert!(reloaded.snapshot().rules.iter().all(|rule| rule
        .provenance
        .as_deref()
        .is_some_and(|p| p.starts_with("hackerone:structured_scope:"))));
    let text = String::from_utf8(import.document.clone()).unwrap();
    assert!(!text.contains("instruction") && !text.contains("Third-party"));
}

#[test]
fn redirect_hops_and_snapshot_binding_are_checked_against_the_import() {
    let import = import(PlatformKind::HackerOne, H1);
    let engine = &import.engine;
    let snapshot = engine.snapshot_id();
    assert_eq!(
        engine
            .evaluate_redirect_hop(
                snapshot,
                NOW + 1,
                Action::Http,
                "https://payments.acme.test/"
            )
            .decision,
        Decision::Deny
    );
    assert_eq!(
        engine
            .evaluate_redirect_hop(snapshot, NOW + 1, Action::Http, "/relative")
            .decision,
        Decision::Unknown
    );
    let stale = ScopeSnapshotId("acme-0".into());
    assert_eq!(
        engine
            .evaluate(&stale, NOW + 1, Action::Http, "api.acme.test")
            .decision,
        Decision::Unknown
    );
}

#[test]
fn hackerone_refuses_partial_pages_and_uncompilable_exclusions() {
    let paged = String::from_utf8(H1.to_vec()).unwrap().replace(
        r#""links": { "self""#,
        r#""links": { "next": "https://api.hackerone.com/page2", "self""#,
    );
    assert!(matches!(
        import_platform_payload(paged.as_bytes(), options(PlatformKind::HackerOne)),
        Err(PlatformImportError::IncompletePagination)
    ));

    let vague = String::from_utf8(H1.to_vec()).unwrap().replace(
        r#""payments.acme.test""#,
        r#""payments.acme.test (all paths)""#,
    );
    match import_platform_payload(vague.as_bytes(), options(PlatformKind::HackerOne)) {
        Err(PlatformImportError::UnresolvedExclusions(items)) => {
            assert_eq!(items, ["hackerone:structured_scope:1002"]);
        }
        other => panic!("expected unresolved exclusion, got {other:?}"),
    }
    let accepted = import_platform_payload(
        vague.as_bytes(),
        PlatformImportOptions {
            accept_unresolved_exclusions: true,
            ..options(PlatformKind::HackerOne)
        },
    )
    .unwrap();
    assert_eq!(accepted.audit.unresolved_exclusions.len(), 1);
}

#[test]
fn duplicate_source_ids_never_merge_silently() {
    let doubled = br#"{"data":[
        {"id":"7","attributes":{"asset_type":"URL","asset_identifier":"a.acme.test","eligible_for_submission":true}},
        {"id":"7","attributes":{"asset_type":"URL","asset_identifier":"a.acme.test","eligible_for_submission":true}}
    ]}"#;
    assert_eq!(
        import(PlatformKind::HackerOne, doubled)
            .audit
            .skipped_duplicates,
        1
    );

    let conflicting = br#"{"data":[
        {"id":"7","attributes":{"asset_type":"URL","asset_identifier":"a.acme.test","eligible_for_submission":true}},
        {"id":"7","attributes":{"asset_type":"URL","asset_identifier":"a.acme.test","eligible_for_submission":false}}
    ]}"#;
    assert!(matches!(
        import_platform_payload(conflicting, options(PlatformKind::HackerOne)),
        Err(PlatformImportError::ConflictingDuplicate(_))
    ));

    // IDs that sanitize to the same text still produce distinct rules.
    let similar = br#"{"data":[
        {"id":"a.b","attributes":{"asset_type":"URL","asset_identifier":"a.acme.test","eligible_for_submission":true}},
        {"id":"a_b","attributes":{"asset_type":"URL","asset_identifier":"a.acme.test","eligible_for_submission":false}}
    ]}"#;
    let import = import(PlatformKind::HackerOne, similar);
    assert_eq!(decide(&import, Action::Http, "a.acme.test"), Decision::Deny);
}

#[test]
fn bugcrowd_exclusion_wins_and_unknown_fields_block() {
    let import = import(PlatformKind::Bugcrowd, BUGCROWD);
    for (target, expected) in [
        ("www.acme.test", Decision::Allow),
        ("status.acme.test", Decision::Deny),
        ("support.acme.test", Decision::Deny),
        ("https://api.acme.test/v2/users", Decision::Allow),
        ("198.51.100.9", Decision::Allow),
    ] {
        assert_eq!(decide(&import, Action::Http, target), expected, "{target}");
    }
    // Display names without a host and mobile apps stay held.
    assert_eq!(import.audit.held_inclusions, 2);
    assert_eq!(import.audit.denied_rules, 2);
    let text = String::from_utf8(import.document.clone()).unwrap();
    assert!(text.contains("bugcrowd:engagement:acme:out:1"));
    assert!(!text.contains("Third-party helpdesk") && !text.contains("min_cents"));

    let original = String::from_utf8(BUGCROWD.to_vec()).unwrap();
    for (from, to) in [
        (r#""out_of_scope": ["#, r#""excluded": ["#),
        (r#""id": "t1", "type": "website","#, r#""id": "t1","#),
        (r#""value": "status.acme.test""#, r#""value": 7"#),
    ] {
        let changed = original.replacen(from, to, 1);
        assert_ne!(changed, original, "{from}");
        assert!(
            matches!(
                import_platform_payload(changed.as_bytes(), options(PlatformKind::Bugcrowd)),
                Err(PlatformImportError::InvalidPayload)
            ),
            "{to}"
        );
    }

    // Glob exclusions such as `links*.acme.test` cannot be compiled and refuse the import.
    let glob = original.replace("support.acme.test", "links*.acme.test");
    assert!(matches!(
        import_platform_payload(glob.as_bytes(), options(PlatformKind::Bugcrowd)),
        Err(PlatformImportError::UnresolvedExclusions(_))
    ));
}

#[test]
fn intigriti_unknown_tier_becomes_an_exclusion() {
    let import = import(PlatformKind::Intigriti, INTIGRITI);
    assert_eq!(
        decide(&import, Action::Http, "www.acme.test"),
        Decision::Allow
    );
    assert_eq!(
        decide(&import, Action::Http, "admin.acme.test"),
        Decision::Deny
    );
    assert_eq!(
        decide(&import, Action::Http, "legacy.acme.test"),
        Decision::Deny
    );
    assert_eq!(
        decide(&import, Action::Http, "198.51.100.7"),
        Decision::Allow
    );
    assert_eq!(import.audit.unknown_placement_denied, 1);
    assert_eq!(import.audit.held_inclusions, 1);

    for tier in ["Bonus", "Tier 999", "Tier pending", "Tier 2 (pending)"] {
        let changed = String::from_utf8(INTIGRITI.to_vec())
            .unwrap()
            .replace(r#""value": "Tier 2""#, &format!(r#""value": "{tier}""#));
        let import =
            import_platform_payload(changed.as_bytes(), options(PlatformKind::Intigriti)).unwrap();
        assert_eq!(
            decide(&import, Action::Http, "www.acme.test"),
            Decision::Deny,
            "{tier}"
        );
    }
}

#[test]
fn bugcrowd_payload_must_belong_to_the_requested_engagement() {
    let other = import_platform_payload(
        BUGCROWD,
        PlatformImportOptions {
            external_program_id: "another-engagement".into(),
            ..options(PlatformKind::Bugcrowd)
        },
    );
    assert!(matches!(other, Err(PlatformImportError::ProgramMismatch)));
}

#[test]
fn intigriti_validity_window_and_stale_revision_block() {
    let import = import(PlatformKind::Intigriti, INTIGRITI);
    let engine = &import.engine;
    let snapshot = engine.snapshot_id();
    let at = |now| {
        engine
            .evaluate(snapshot, now, Action::Http, "www.acme.test")
            .decision
    };
    assert_eq!(at(NOW - 1), Decision::Unknown);
    assert_eq!(at(NOW), Decision::Allow);
    assert_eq!(at(NOW + 86_399), Decision::Allow);
    assert_eq!(at(NOW + 86_400), Decision::Unknown);

    for expires_at in [NOW, NOW - 1, NOW + 7 * 86_400 + 1] {
        assert!(matches!(
            import_platform_payload(
                INTIGRITI,
                PlatformImportOptions {
                    expires_at,
                    ..options(PlatformKind::Intigriti)
                }
            ),
            Err(PlatformImportError::InvalidValidity)
        ));
    }
}

#[test]
fn documents_cannot_mix_manual_and_platform_provenance() {
    let import = import(PlatformKind::Intigriti, INTIGRITI);
    let text = String::from_utf8(import.document).unwrap();

    let manual = text.replace(r#""platform_native""#, r#""manual_reviewed""#);
    assert!(ScopeEngine::from_yaml(manual.as_bytes()).is_err());

    let feed = text.replace(r#""platform_native""#, r#""discovery_feed""#);
    assert!(ScopeEngine::from_yaml(feed.as_bytes()).is_err());

    let mut unattributed: serde_json::Value = serde_json::from_str(&text).unwrap();
    unattributed["snapshot"]["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("provenance")
        .unwrap();
    let unattributed = serde_json::to_vec(&unattributed).unwrap();
    assert!(ScopeEngine::from_yaml(&unattributed).is_err());

    let forged = text.replacen(r#""payload_blake3": ""#, r#""payload_blake3": "zz"#, 1);
    assert!(ScopeEngine::from_yaml(forged.as_bytes()).is_err());
}

fn blake3_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    // Keep the test independent from the library's own hashing call.
    let digest = blake3::hash(bytes);
    let mut out = String::new();
    for byte in digest.as_bytes() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
