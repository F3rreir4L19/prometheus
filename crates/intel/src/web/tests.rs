use domain::WebCollector;
use scope_engine::ScopeEngine;

use super::*;

const SCOPE: &[u8] = include_bytes!("../../../../examples/web/web-scope.yaml");
const KATANA_1: &[u8] = include_bytes!("../../../../examples/web/katana-run1.jsonl");
const KATANA_2: &[u8] = include_bytes!("../../../../examples/web/katana-run2.jsonl");
const HAR: &[u8] = include_bytes!("../../../../examples/web/browser-session.har");

fn engine() -> ScopeEngine {
    ScopeEngine::from_yaml(SCOPE).unwrap()
}

fn katana(input: &[u8]) -> WebImport {
    let engine = engine();
    import_katana(input, &engine, engine.snapshot_id(), 10).unwrap()
}

fn find<'a>(import: &'a WebImport, route: &str) -> &'a WebEndpoint {
    import
        .endpoints
        .iter()
        .find(|endpoint| endpoint.route == route)
        .unwrap_or_else(|| panic!("missing {route}"))
}

#[test]
fn katana_keeps_only_allowed_urls_and_counts_the_rest() {
    let import = katana(KATANA_1);
    assert_eq!(import.collector, WebCollector::KatanaImport);
    assert_eq!(
        import.counts,
        WebImportCounts {
            records: 11,
            allowed: 7,
            denied: 1,
            unknown: 2,
            malformed: 1,
            refused: 0,
            duplicates: 0,
            conflicting: 0,
            bodies_hashed: 4,
            bodies_skipped: 0,
            endpoints: 7,
            distinct_shapes: 7,
        }
    );
    let routes: Vec<_> = import
        .endpoints
        .iter()
        .map(WebEndpoint::canonical_key)
        .collect();
    assert!(routes
        .iter()
        .all(|r| !r.contains("admin") && !r.contains("example.org")));
    assert!(routes.contains(&"POST https://www.acme.test/login?password&username".to_owned()));
    assert!(routes.contains(&"POST https://api.acme.test/v1/events?batch".to_owned()));
    assert!(routes.contains(&"GET https://api.acme.test/v1/session".to_owned()));
}

#[test]
fn persisted_fields_hold_no_query_values_bodies_or_tokens() {
    let import = katana(KATANA_1);
    let users = find(&import, "GET https://api.acme.test/v1/users/42");
    assert_eq!(users.param_signature, "expand&token");
    assert_eq!(
        users.route_shape,
        "https://api.acme.test /v1/users/{int}?expand&token"
    );
    assert_eq!(users.content_class, "json");
    assert_eq!(users.status, Some(200));
    assert_eq!(users.redaction_profile, "web-body/1");
    let script = find(
        &import,
        "GET https://cdn.acme.test/static/app.3f9a8c1b2d4e5f60.js",
    );
    assert_eq!(script.content_class, "script");
    assert_eq!(
        script.route_shape,
        "https://cdn.acme.test /static/app.{hex}.js"
    );

    let stored = serde_json::to_string(&import.endpoints).unwrap();
    for secret in [
        "abc",
        "jane@acme.test",
        "Q2xh9VtZbR4kLm8nPq1sT6uW",
        "help@acme.test",
        "Welcome",
    ] {
        assert!(!stored.contains(secret), "{secret}");
    }
    assert!(!stored.contains("scope_url"));
}

#[test]
fn second_run_changes_script_hash_and_adds_an_endpoint() {
    let first = katana(KATANA_1);
    let second = katana(KATANA_2);
    let route = "GET https://cdn.acme.test/static/app.3f9a8c1b2d4e5f60.js";
    assert_ne!(
        find(&first, route).content_hash,
        find(&second, route).content_hash
    );

    // Only the e-mail changed in the JSON body, and e-mails are redacted, so the hash holds.
    let users = "GET https://api.acme.test/v1/users/42";
    assert_eq!(
        find(&first, users).content_hash,
        find(&second, users).content_hash
    );
    // The parameter signature differs (`token` is gone), so this is a different endpoint key.
    assert_ne!(
        find(&first, users).canonical_key(),
        find(&second, users).canonical_key()
    );

    let pdf = find(
        &second,
        "GET https://api.acme.test/v1/invoices/3fa85f64-5717-4562-b3fc-2c963f66afa6/pdf",
    );
    assert_eq!(pdf.body, "absent");
    assert_eq!(
        pdf.route_shape,
        "https://api.acme.test /v1/invoices/{uuid}/pdf"
    );
}

#[test]
fn har_entries_are_scoped_for_http_and_skip_binary_bodies() {
    let engine = engine();
    let import = import_har(HAR, &engine, engine.snapshot_id(), 10).unwrap();
    assert_eq!(import.collector, WebCollector::HarImport);
    assert_eq!(import.counts.allowed, 3);
    assert_eq!(import.counts.denied, 1);
    assert_eq!(import.counts.bodies_hashed, 1);
    assert_eq!(import.counts.bodies_skipped, 1);

    let avatar = find(&import, "GET https://app.acme.test/api/avatar/7");
    assert_eq!(avatar.body, "binary");
    let reset = find(&import, "POST https://app.acme.test/api/reset/[token]");
    assert_eq!(reset.status, None);
    assert_eq!(
        reset.route_shape,
        "https://app.acme.test /api/reset/{opaque}"
    );

    let stored = serde_json::to_string(&import.endpoints).unwrap();
    for secret in [
        "Zk3pQ9xV7mWbT2rLs8YdN4aa",
        "SyntheticSessionValue",
        "Rotated987",
        "Profile of user",
    ] {
        assert!(!stored.contains(secret), "{secret}");
    }
}

#[test]
fn inactive_snapshot_or_wrong_id_admits_nothing() {
    let engine = engine();
    let expired = import_katana(KATANA_1, &engine, engine.snapshot_id(), 4_102_444_800).unwrap();
    assert_eq!(expired.counts.allowed, 0);
    assert!(expired.endpoints.is_empty());

    let other = ScopeSnapshotId("web-lab-v0".into());
    let stale = import_katana(KATANA_1, &engine, &other, 10).unwrap();
    assert!(stale.endpoints.is_empty());
}

#[test]
fn katana_crawl_permission_is_required() {
    let http_only = String::from_utf8(SCOPE.to_vec())
        .unwrap()
        .replace("actions: [http, crawl] }", "actions: [http] }");
    let engine = ScopeEngine::from_yaml(http_only.as_bytes()).unwrap();
    let import = import_katana(KATANA_1, &engine, engine.snapshot_id(), 10).unwrap();
    assert!(import.endpoints.is_empty());
    let har = import_har(HAR, &engine, engine.snapshot_id(), 10).unwrap();
    assert_eq!(har.endpoints.len(), 3);
}

#[test]
fn duplicates_and_conflicts_keep_the_first_record() {
    let line = |body: &str| {
        format!(
            r#"{{"request":{{"method":"GET","endpoint":"https://www.acme.test/p"}},"response":{{"status_code":200,"headers":{{"content-type":"text/html"}},"body":"{body}"}}}}"#
        )
    };
    let input = [line("a"), line("a"), line("b")].join("\n");
    let import = katana(input.as_bytes());
    assert_eq!(import.counts.duplicates, 1);
    assert_eq!(import.counts.conflicting, 1);
    assert_eq!(import.endpoints.len(), 1);
}

#[test]
fn limits_and_invalid_har_are_errors() {
    let engine = engine();
    let snapshot = engine.snapshot_id();
    assert_eq!(
        import_har(b"{\"log\":{}}", &engine, snapshot, 10).unwrap_err(),
        WebInputError::InvalidHar
    );
    let many =
        "{\"request\":{\"endpoint\":\"https://www.acme.test/\"}}\n".repeat(MAX_WEB_RECORDS + 1);
    assert_eq!(
        import_katana(many.as_bytes(), &engine, snapshot, 10).unwrap_err(),
        WebInputError::RecordLimit
    );
}

#[test]
fn redaction_profile_replaces_secrets_and_keeps_structure() {
    assert_eq!(
        redact_text("mail jane.doe@acme.test now"),
        "mail [email] now"
    );
    assert_eq!(
        redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"),
        "Authorization: Bearer [jwt]"
    );
    assert_eq!(
        redact_text("/blob/d41d8cd98f00b204e9800998ecf8427e.png"),
        "/blob/[hex].png"
    );
    assert_eq!(
        redact_text("nonce=Q2xh9VtZbR4kLm8nPq1sT6uW;"),
        "nonce=[token];"
    );
    assert_eq!(redact_text("/v1/users/42/orders"), "/v1/users/42/orders");
    assert_eq!(
        redact_text("ordinary-css-class-name"),
        "ordinary-css-class-name"
    );
}

#[test]
fn truncated_dom_fingerprints_are_marked_and_never_clustered() {
    let engine = engine();
    let body = "<i></i>".repeat(crate::dom::MAX_DOM_TOKENS);
    let line = serde_json::json!({
        "request": {"method": "GET", "endpoint": "https://www.acme.test/huge"},
        "response": {"status_code": 200, "headers": {"content-type": "text/html"}, "body": body}
    })
    .to_string();
    let import = import_katana(line.as_bytes(), &engine, engine.snapshot_id(), 10).unwrap();
    let page = &import.endpoints[0];
    assert_eq!(page.dom_truncated, Some(true));
    assert!(page.structural_hash.is_some());
    assert_eq!(page.simhash, None);

    let small = katana(KATANA_1);
    let home = find(&small, "GET https://www.acme.test/");
    assert_eq!(home.dom_truncated, Some(false));
    assert!(home.simhash.is_some());
}
