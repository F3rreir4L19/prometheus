//! M3d acceptance: a labeled corpus goes through import and clustering, a reviewer splits the
//! false merges, and the next rebuild keeps them apart without deleting any observation.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use anyhow::{ensure, Result};
use intel::eval::corpus;
use serde_json::{json, Value};
use sqlx::SqlitePool;

fn worker() -> Command {
    Command::new(env!("CARGO_BIN_EXE_prometheus-worker"))
}

fn scope() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/web/web-scope.yaml")
}

fn report(output: &Output) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// Same skeleton as the 404 page, different meaning: the structural fingerprint cannot tell.
fn maintenance(html: &str) -> String {
    html.replace(" not found</p>", " is under maintenance</p>")
}

fn har(pages: &[(String, String)]) -> Value {
    let entries: Vec<Value> = pages
        .iter()
        .map(|(path, html)| {
            json!({
                "request": {"method": "GET", "url": format!("https://www.acme.test{path}")},
                "response": {"status": 200, "content": {"mimeType": "text/html", "text": html}}
            })
        })
        .collect();
    json!({"log": {"version": "1.2", "entries": entries}})
}

async fn false_merges(pool: &SqlitePool) -> Result<(usize, Vec<(String, String)>)> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT m.cluster_id, m.observation_id, a.canonical_key
         FROM dedup_memberships m
         JOIN dedup_clusters c ON c.id = m.cluster_id
         JOIN observations o ON o.id = m.observation_id
         JOIN assets a ON a.id = o.asset_id
         WHERE m.removed_at IS NULL AND c.algorithm_version = 'dom-cluster/2'",
    )
    .fetch_all(pool)
    .await?;
    let mut clusters: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (cluster, observation, key) in rows {
        // `GET https://www.acme.test/<label>/<n>`
        let label = key.split('/').nth(3).unwrap_or_default().to_owned();
        clusters
            .entry(cluster)
            .or_default()
            .push((observation, label));
    }
    let mut pairs = 0;
    let mut minority = Vec::new();
    for (cluster, members) in clusters {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, label) in &members {
            *counts.entry(label).or_default() += 1;
        }
        let total = members.len();
        let same: usize = counts.values().map(|n| n * (n - 1) / 2).sum();
        pairs += total * (total - 1) / 2 - same;
        if counts.len() > 1 {
            let majority = counts
                .iter()
                .max_by_key(|(label, n)| (**n, std::cmp::Reverse(**label)))
                .map(|(label, _)| (*label).to_owned())
                .unwrap_or_default();
            for (observation, label) in &members {
                if *label != majority {
                    minority.push((cluster.clone(), observation.clone()));
                }
            }
        }
    }
    Ok((pairs, minority))
}

#[tokio::test]
async fn reviewer_splits_remove_false_merges_and_keep_observations() -> Result<()> {
    let mut pages: Vec<(String, String)> = Vec::new();
    for (index, page) in corpus(1, 3).into_iter().enumerate() {
        if page.label == "error_404" {
            pages.push((format!("/maintenance/{index}"), maintenance(&page.html)));
        }
        pages.push((format!("/{}/{index}", page.label), page.html));
    }
    let labels: BTreeSet<&str> = pages
        .iter()
        .filter_map(|(path, _)| path.split('/').nth(1))
        .collect();
    assert_eq!(labels.len(), 11);

    let dir = tempfile::tempdir()?;
    let db = dir.path().join("eval.sqlite");
    let input = dir.path().join("corpus.har");
    std::fs::write(&input, serde_json::to_vec(&har(&pages))?)?;
    report(
        &worker()
            .args(["publish-scope", "--scope"])
            .arg(scope())
            .arg("--db")
            .arg(&db)
            .output()?,
    )?;
    let imported = report(
        &worker()
            .args(["web-inventory", "--source", "har", "--scope"])
            .arg(scope())
            .arg("--input")
            .arg(&input)
            .arg("--db")
            .arg(&db)
            .args(["--run-key", "corpus-1", "--observed-at", "1000"])
            .output()?,
    )?;
    assert_eq!(imported["counts"]["endpoints"], pages.len());

    let clusters = |action: &[&str]| -> Result<Value> {
        report(
            &worker()
                .args(["web-clusters", "--db"])
                .arg(&db)
                .args(["--program", "web-lab"])
                .args(action)
                .output()?,
        )
    };
    let first = clusters(&["rebuild"])?;
    assert_eq!(first["placed"], pages.len());

    let pool = SqlitePool::connect(&format!("sqlite://{}", db.display())).await?;
    let observations_before: i64 = sqlx::query_scalar("SELECT count(*) FROM observations")
        .fetch_one(&pool)
        .await?;
    let (merged_pairs, minority) = false_merges(&pool).await?;
    assert!(
        merged_pairs > 0,
        "the maintenance trap must merge with 404 pages"
    );

    for (cluster, observation) in &minority {
        clusters(&[
            "split",
            "--cluster",
            cluster,
            "--observation",
            observation,
            "--reviewer",
            "analyst-1",
        ])?;
    }
    let second = clusters(&["rebuild"])?;
    assert_eq!(second["placed"], minority.len());
    assert!(second["respected_splits"].as_u64().unwrap_or_default() >= minority.len() as u64);

    let (after, _) = false_merges(&pool).await?;
    assert_eq!(after, 0);
    let observations_after: i64 = sqlx::query_scalar("SELECT count(*) FROM observations")
        .fetch_one(&pool)
        .await?;
    assert_eq!(observations_after, observations_before);
    let closed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM dedup_memberships WHERE removed_at IS NOT NULL")
            .fetch_one(&pool)
            .await?;
    assert_eq!(closed, minority.len() as i64);
    Ok(())
}
