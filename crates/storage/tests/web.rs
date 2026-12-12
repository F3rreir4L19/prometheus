//! The writer revalidates every endpoint under its own lock, whatever the caller checked.

use domain::{WebCollector, WebEndpoint};
use scope_engine::ScopeEngine;
use storage::{open_in_memory, publish_reviewed_scope, record_web_run, StorageError, WebRunInput};

fn engine(actions: &str) -> anyhow::Result<ScopeEngine> {
    Ok(ScopeEngine::from_yaml(
        format!(
            "version: 1
snapshot:
  id: web-1
  program_id: web
  source: manual_reviewed
  valid_from: 1
  expires_at: 1000
  supersedes_id: null
  rules:
    - {{ id: deny, effect: deny, kind: domain, target: admin.acme.test, actions: [http, crawl] }}
    - {{ id: allow, effect: allow, kind: wildcard, target: '*.acme.test', actions: {actions} }}
"
        )
        .as_bytes(),
    )?)
}

fn endpoint(url: &str) -> WebEndpoint {
    let (origin, path) = url.split_at(url[8..].find('/').map_or(url.len(), |i| i + 8));
    WebEndpoint {
        scope_url: url.to_owned(),
        origin: origin.to_owned(),
        route: format!("GET {origin}{path}"),
        param_signature: String::new(),
        route_shape: format!("{origin} {path}"),
        route_shape_id: "0".repeat(32),
        route_algorithm: "route-shape/1".into(),
        content_hash: "a".repeat(64),
        redaction_profile: "web-body/1".into(),
        method: "GET".into(),
        status: Some(200),
        content_class: "html".into(),
        body: "hashed".into(),
    }
}

async fn record(
    engine: &ScopeEngine,
    collector: WebCollector,
    endpoints: &[WebEndpoint],
    run_key: &str,
    at: u64,
) -> Result<storage::PassiveRunResult, StorageError> {
    let pool = open_in_memory().await?;
    publish_reviewed_scope(&pool, engine, || Ok(5)).await?;
    record_web_run(
        &pool,
        engine,
        WebRunInput {
            run_key,
            observed_at: at,
            collector,
            endpoints,
            audit: Default::default(),
        },
        || Ok(10),
    )
    .await
}

#[tokio::test]
async fn excluded_or_unpermitted_endpoints_never_persist() -> anyhow::Result<()> {
    let crawl = engine("[http, crawl]")?;
    let allowed = [endpoint("https://www.acme.test/")];
    assert_eq!(
        record(&crawl, WebCollector::KatanaImport, &allowed, "ok", 6)
            .await?
            .deltas
            .len(),
        1
    );

    let excluded = [endpoint("https://admin.acme.test/")];
    assert!(matches!(
        record(&crawl, WebCollector::KatanaImport, &excluded, "deny", 6).await,
        Err(StorageError::UnauthorizedEndpoint)
    ));

    let http_only = engine("[http]")?;
    assert!(matches!(
        record(&http_only, WebCollector::KatanaImport, &allowed, "crawl", 6).await,
        Err(StorageError::UnauthorizedEndpoint)
    ));
    assert!(
        record(&http_only, WebCollector::HarImport, &allowed, "har", 6)
            .await
            .is_ok()
    );

    let mut forged = endpoint("https://www.acme.test/");
    forged.route = "GET https://admin.acme.test/".into();
    assert!(matches!(
        record(&crawl, WebCollector::KatanaImport, &[forged], "forged", 6).await,
        Err(StorageError::UnauthorizedEndpoint)
    ));

    assert!(matches!(
        record(&crawl, WebCollector::KatanaImport, &allowed, "future", 11).await,
        Err(StorageError::InvalidObservationTime)
    ));
    Ok(())
}
