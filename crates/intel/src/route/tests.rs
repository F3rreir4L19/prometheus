use domain::{Action, Decision};
use scope_engine::ScopeEngine;

use super::*;

const FIXTURE: &str = include_str!("../../../../examples/routes/route-shapes.tsv");

#[test]
fn fixture_shapes_match_expected_templates() {
    let mut checked = 0;
    for (line, row) in FIXTURE.lines().enumerate() {
        if row.starts_with('#') || row.trim().is_empty() {
            continue;
        }
        let (url, expected) = row.split_once('\t').expect("two columns");
        let shape = shape_url(url).unwrap_or_else(|e| panic!("line {}: {url}: {e}", line + 1));
        assert_eq!(shape.template(), expected, "line {}", line + 1);
        checked += 1;
    }
    assert!(checked >= 25);
}

#[test]
fn ambiguous_or_unsupported_urls_are_refused() {
    for (url, error) in [
        ("https://acme.test/a//b", RouteError::AmbiguousPath),
        ("https://acme.test/a/../b", RouteError::AmbiguousPath),
        ("https://acme.test/a/./b", RouteError::AmbiguousPath),
        ("https://acme.test/a%2fb", RouteError::AmbiguousPath),
        ("https://acme.test/a\\b", RouteError::AmbiguousPath),
        ("https://acme.test\\a\\..\\admin", RouteError::AmbiguousPath),
        ("https://acme.test\\admin", RouteError::AmbiguousPath),
        ("https://acme.test/a b", RouteError::AmbiguousPath),
        ("https://acme.test/{int}", RouteError::AmbiguousPath),
        ("ftp://acme.test/file", RouteError::UnsupportedScheme),
        ("acme.test/path", RouteError::InvalidUrl),
        ("https://user:pass@acme.test/", RouteError::InvalidUrl),
    ] {
        assert_eq!(shape_url(url), Err(error), "{url}");
    }
    let long = format!("https://acme.test/{}", "a".repeat(MAX_URL_BYTES));
    assert_eq!(shape_url(&long), Err(RouteError::TooLong));
    let deep = format!("https://acme.test{}", "/a".repeat(MAX_SEGMENTS + 1));
    assert_eq!(shape_url(&deep), Err(RouteError::TooManySegments));

    let keys = |n: usize| {
        (0..n)
            .map(|i| format!("k{i}=1"))
            .collect::<Vec<_>>()
            .join("&")
    };
    assert!(shape_url(&format!("https://acme.test/s?{}", keys(MAX_QUERY_KEYS))).is_ok());
    assert_eq!(
        shape_url(&format!("https://acme.test/s?{}", keys(MAX_QUERY_KEYS + 1))),
        Err(RouteError::TooManyQueryKeys)
    );
    // Repeated names count once.
    assert!(shape_url(&format!("https://acme.test/s?{}", "a=1&".repeat(200))).is_ok());
}

#[test]
fn query_values_and_unsafe_keys_never_reach_the_template() {
    let shape = shape_url("https://acme.test/s?token=abc123&%3Cscript%3E=1&ok_key=2").unwrap();
    let template = shape.template();
    assert_eq!(template, "https://acme.test /s?ok_key&token&{key}");
    assert!(!template.contains("abc123") && !template.contains("script"));
}

#[test]
fn shape_ids_are_stable_and_versioned() {
    let a = shape_url("https://api.acme.test/v1/users/1").unwrap();
    let b = shape_url("https://api.acme.test/v1/users/999").unwrap();
    let c = shape_url("https://api.acme.test/v2/users/1").unwrap();
    assert_eq!(a.shape_id(), b.shape_id());
    assert_ne!(a.shape_id(), c.shape_id());
    assert_eq!(a.shape_id().len(), 32);
    assert_eq!(a.algorithm_version(), "route-shape/1");
}

#[test]
fn slugs_need_cohort_evidence() {
    let articles: Vec<String> = (0..8)
        .map(|i| format!("https://blog.acme.test/posts/how-to-step-{i}"))
        .collect();
    let few = shape_cohort(articles.iter().take(7).map(String::as_str));
    assert_eq!(few.counts.distinct_shapes, 7);

    let enough = shape_cohort(articles.iter().map(String::as_str));
    assert_eq!(enough.counts.distinct_shapes, 1);
    assert_eq!(
        enough.shapes[0].as_ref().unwrap().template(),
        "https://blog.acme.test /posts/{slug}"
    );

    // A non-slug literal at the same position keeps the whole group literal.
    let mut mixed = articles.clone();
    mixed.push("https://blog.acme.test/posts/archive".into());
    let mixed = shape_cohort(mixed.iter().map(String::as_str));
    assert_eq!(mixed.counts.distinct_shapes, 9);

    // Slug evidence does not cross origins or prefixes.
    let mut split = articles[..4].to_vec();
    split.extend((4..8).map(|i| format!("https://blog.acme.test/drafts/how-to-step-{i}")));
    assert_eq!(
        shape_cohort(split.iter().map(String::as_str))
            .counts
            .distinct_shapes,
        8
    );
}

#[test]
fn cohort_keeps_one_result_per_input_in_order() {
    let inputs = [
        "https://acme.test/a/1",
        "https://acme.test/a//1",
        "https://acme.test/b/2",
    ];
    let cohort = shape_cohort(inputs);
    assert_eq!(cohort.shapes.len(), 3);
    assert!(cohort.shapes[1].is_err());
    assert_eq!(
        cohort.shapes[2].as_ref().unwrap().template(),
        "https://acme.test /b/{int}"
    );
    assert_eq!(
        cohort.counts,
        CohortCounts {
            shaped: 2,
            refused: 1,
            distinct_shapes: 2
        }
    );
}

#[test]
fn templates_never_authorize_a_destination() {
    let engine = engine(&[
        "{ id: all, effect: allow, kind: wildcard, target: '*.acme.test', actions: [http] }",
        "{ id: prefix, effect: allow, kind: url_prefix, target: 'https://api.acme.test/v1', actions: [http] }",
    ]);
    for url in [
        "https://api.acme.test/v1/users/42",
        "https://api.acme.test/v1/orders/3fa85f64-5717-4562-b3fc-2c963f66afa6",
        "https://blog.acme.test/search?q=1",
    ] {
        assert_eq!(
            engine
                .evaluate(engine.snapshot_id(), 1, Action::Http, url)
                .decision,
            Decision::Allow
        );
        let template = shape_url(url).unwrap().template();
        assert_eq!(
            engine
                .evaluate(engine.snapshot_id(), 1, Action::Http, &template)
                .decision,
            Decision::Unknown,
            "{template}"
        );
    }
}

fn engine(rules: &[&str]) -> ScopeEngine {
    let rules: String = rules.iter().map(|rule| format!("    - {rule}\n")).collect();
    let document = format!(
        "version: 1\nsnapshot:\n  id: routes-1\n  program_id: routes\n  source: manual_reviewed\n  valid_from: 0\n  expires_at: 100\n  supersedes_id: null\n  rules:\n{rules}"
    );
    ScopeEngine::from_yaml(document.as_bytes()).unwrap()
}

proptest::proptest! {
    #[test]
    fn no_template_is_ever_a_target(
        segments in proptest::collection::vec("[a-zA-Z0-9._~-]{1,24}", 0..6),
        keys in proptest::collection::vec("[a-z]{1,8}", 0..3),
    ) {
        let mut url = format!("https://api.acme.test/{}", segments.join("/"));
        if !keys.is_empty() {
            url.push('?');
            url.push_str(&keys.iter().map(|k| format!("{k}=1")).collect::<Vec<_>>().join("&"));
        }
        let engine = engine(&[
            "{ id: all, effect: allow, kind: wildcard, target: '*.acme.test', actions: [http] }",
        ]);
        if let Ok(shape) = shape_url(&url) {
            let verdict = engine.evaluate(engine.snapshot_id(), 1, Action::Http, &shape.template());
            proptest::prop_assert_eq!(verdict.decision, Decision::Unknown);
        }
    }
}
