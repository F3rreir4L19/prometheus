//! Issue #10: a merge and its reversal keep every observation and the algorithm version.

use domain::{WebCollector, WebEndpoint};
use scope_engine::ScopeEngine;
use sqlx::SqlitePool;
use storage::{
    open_in_memory, publish_reviewed_scope, rebuild_dom_clusters, record_web_run,
    split_dom_membership, StorageError, WebRunInput, DOM_CLUSTER_VERSION,
};

const BASE: u64 = 0x0f0f_00ff_1234_abcd;

fn endpoint(path: &str, simhash: u64) -> WebEndpoint {
    let origin = "https://www.acme.test";
    WebEndpoint {
        scope_url: format!("{origin}{path}"),
        origin: origin.into(),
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
        structural_hash: Some(format!("{simhash:064x}")),
        simhash: Some(simhash),
        dom_algorithm: Some("dom-structure/1".into()),
        dom_truncated: Some(false),
    }
}

async fn setup() -> anyhow::Result<(SqlitePool, Vec<String>)> {
    let engine = ScopeEngine::from_yaml(
        b"version: 1
snapshot:
  id: web-1
  program_id: web
  source: manual_reviewed
  valid_from: 1
  expires_at: 1000
  supersedes_id: null
  rules:
    - { id: allow, effect: allow, kind: wildcard, target: '*.acme.test', actions: [http] }
",
    )?;
    let pool = open_in_memory().await?;
    publish_reviewed_scope(&pool, &engine, || Ok(5)).await?;
    let endpoints = [
        endpoint("/a", BASE),
        endpoint("/b", BASE ^ 0b1),
        endpoint("/c", BASE ^ 0b110),
        endpoint("/far", !BASE),
    ];
    let result = record_web_run(
        &pool,
        &engine,
        WebRunInput {
            run_key: "run-1",
            observed_at: 6,
            collector: WebCollector::HarImport,
            endpoints: &endpoints,
            audit: Default::default(),
        },
        || Ok(10),
    )
    .await?;
    assert_eq!(result.deltas.len(), 4);
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT o.id FROM observations o JOIN assets a ON a.id = o.asset_id ORDER BY a.canonical_key",
    )
    .fetch_all(&pool)
    .await?;
    Ok((pool, ids))
}

async fn live_cluster(pool: &SqlitePool, observation: &str) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT cluster_id FROM dedup_memberships WHERE observation_id = ? AND removed_at IS NULL",
    )
    .bind(observation)
    .fetch_optional(pool)
    .await?)
}

#[tokio::test]
async fn split_reverses_a_merge_without_losing_history() -> anyhow::Result<()> {
    let (pool, ids) = setup().await?;
    let [a, b, c, far] = [&ids[0], &ids[1], &ids[2], &ids[3]];

    let first = rebuild_dom_clusters(&pool, "web", 20).await?;
    assert_eq!((first.placed, first.new_clusters, first.joined), (4, 2, 2));
    let merged = live_cluster(&pool, a).await?.unwrap_or_default();
    assert_eq!(live_cluster(&pool, b).await?, Some(merged.clone()));
    assert_eq!(live_cluster(&pool, c).await?, Some(merged.clone()));
    assert_ne!(live_cluster(&pool, far).await?, Some(merged.clone()));

    // Rebuilds are incremental and stable.
    assert_eq!(rebuild_dom_clusters(&pool, "web", 21).await?.placed, 0);

    split_dom_membership(&pool, "web", &merged, b, "analyst-1", 30).await?;
    assert_eq!(live_cluster(&pool, b).await?, None);
    assert!(matches!(
        split_dom_membership(&pool, "web", &merged, b, "analyst-1", 31).await,
        Err(StorageError::NoLiveMembership)
    ));
    assert!(matches!(
        split_dom_membership(&pool, "web", &merged, c, "bad reviewer!", 31).await,
        Err(StorageError::InvalidReviewer)
    ));

    // The reviewer's decision holds: `b` is near the leader but founds its own cluster.
    let after = rebuild_dom_clusters(&pool, "web", 40).await?;
    assert_eq!(
        (after.placed, after.new_clusters, after.respected_splits),
        (1, 1, 1)
    );
    let own = live_cluster(&pool, b).await?.unwrap_or_default();
    assert_ne!(own, merged);
    assert_eq!(live_cluster(&pool, c).await?, Some(merged.clone()));

    // History: both memberships of `b` remain, the old one closed at the split.
    let history: Vec<(String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT cluster_id, joined_at, removed_at FROM dedup_memberships
         WHERE observation_id = ? ORDER BY joined_at",
    )
    .bind(b)
    .fetch_all(&pool)
    .await?;
    assert_eq!(
        history,
        vec![(merged.clone(), 20, Some(30)), (own.clone(), 40, None)]
    );
    let versions: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT algorithm_version FROM dedup_clusters")
            .fetch_all(&pool)
            .await?;
    assert_eq!(versions, [DOM_CLUSTER_VERSION]);
    let decisions: Vec<(String, String)> =
        sqlx::query_as("SELECT decision, reviewer FROM dedup_overrides")
            .fetch_all(&pool)
            .await?;
    assert_eq!(decisions, [("split".to_owned(), "analyst-1".to_owned())]);

    // Observations are untouched and history cannot be rewritten.
    let observations: i64 = sqlx::query_scalar("SELECT count(*) FROM observations")
        .fetch_one(&pool)
        .await?;
    assert_eq!(observations, 4);
    for statement in [
        "DELETE FROM dedup_memberships",
        "UPDATE dedup_memberships SET removed_at = NULL WHERE removed_at IS NOT NULL",
        "UPDATE dedup_memberships SET cluster_id = 'x'",
        "UPDATE dedup_clusters SET algorithm_version = 'other'",
        "DELETE FROM dedup_overrides",
        "UPDATE observations SET simhash = NULL",
    ] {
        assert!(
            sqlx::query(statement).execute(&pool).await.is_err(),
            "{statement}"
        );
    }
    Ok(())
}
