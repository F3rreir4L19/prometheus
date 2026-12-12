//! Reversible DOM clusters (ADR 0007, M3c, issue #10). Assignment is incremental: existing
//! memberships are never reshuffled, only new or released observations are placed. A reviewer
//! split closes a membership and records a decision that later rebuilds respect.

use std::collections::HashSet;

use serde::Serialize;
use sqlx::SqlitePool;

use crate::{stable_id, StorageError};

/// Leader clustering on `simhash64-shingle4/1` with a Hamming radius of 3 bits.
pub const DOM_CLUSTER_VERSION: &str = "dom-cluster/1";
pub const DOM_CLUSTER_RADIUS: u32 = 3;
const MAX_REVIEWER_BYTES: usize = 64;

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct ClusterReport {
    pub algorithm_version: &'static str,
    pub placed: usize,
    pub joined: usize,
    pub new_clusters: usize,
    /// Candidate placements skipped because a reviewer split the pair before.
    pub respected_splits: usize,
}

struct Leader {
    cluster_id: String,
    simhash: u64,
}

fn simhash(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

/// Place every fingerprinted observation of the program that has no live DOM membership.
pub async fn rebuild_dom_clusters(
    pool: &SqlitePool,
    program_id: &str,
    now: u64,
) -> Result<ClusterReport, StorageError> {
    let now_sql = i64::try_from(now)?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;

    let leader_rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT c.id, o.simhash FROM dedup_clusters c
         JOIN observations o ON o.id = c.leader_observation_id
         WHERE c.program_id = ? AND c.algorithm_version = ? AND o.simhash IS NOT NULL
         ORDER BY c.created_at, c.id",
    )
    .bind(program_id)
    .bind(DOM_CLUSTER_VERSION)
    .fetch_all(&mut *tx)
    .await?;
    let mut leaders: Vec<Leader> = leader_rows
        .into_iter()
        .filter_map(|(cluster_id, bytes)| {
            simhash(&bytes).map(|simhash| Leader {
                cluster_id,
                simhash,
            })
        })
        .collect();

    let splits: HashSet<(String, String)> = sqlx::query_as(
        "SELECT observation_id, cluster_id FROM dedup_overrides
         WHERE program_id = ? AND decision = 'split'",
    )
    .bind(program_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();

    let pending: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT o.id, o.simhash FROM observations o
         WHERE o.program_id = ? AND o.simhash IS NOT NULL
         AND NOT EXISTS (
             SELECT 1 FROM dedup_memberships m JOIN dedup_clusters c ON c.id = m.cluster_id
             WHERE m.observation_id = o.id AND m.removed_at IS NULL AND c.algorithm_version = ?
         )
         ORDER BY o.id",
    )
    .bind(program_id)
    .bind(DOM_CLUSTER_VERSION)
    .fetch_all(&mut *tx)
    .await?;

    let mut report = ClusterReport {
        algorithm_version: DOM_CLUSTER_VERSION,
        ..ClusterReport::default()
    };
    for (observation_id, bytes) in pending {
        let Some(value) = simhash(&bytes) else {
            continue;
        };
        let mut chosen = None;
        for leader in &leaders {
            if (leader.simhash ^ value).count_ones() > DOM_CLUSTER_RADIUS {
                continue;
            }
            if splits.contains(&(observation_id.clone(), leader.cluster_id.clone())) {
                report.respected_splits += 1;
                continue;
            }
            chosen = Some(leader.cluster_id.clone());
            break;
        }
        let cluster_id = match chosen {
            Some(cluster_id) => {
                report.joined += 1;
                cluster_id
            }
            None => {
                // A released leader may found another cluster; its earlier ones stay in history.
                let generation: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM dedup_clusters WHERE leader_observation_id = ?",
                )
                .bind(&observation_id)
                .fetch_one(&mut *tx)
                .await?;
                let cluster_id = stable_id(
                    "dom-cluster",
                    &[
                        program_id,
                        DOM_CLUSTER_VERSION,
                        &observation_id,
                        &generation.to_string(),
                    ],
                );
                sqlx::query(
                    "INSERT INTO dedup_clusters (id, program_id, algorithm_version, created_at, leader_observation_id)
                     VALUES (?, ?, ?, ?, ?)",
                )
                .bind(&cluster_id)
                .bind(program_id)
                .bind(DOM_CLUSTER_VERSION)
                .bind(now_sql)
                .bind(&observation_id)
                .execute(&mut *tx)
                .await?;
                leaders.push(Leader {
                    cluster_id: cluster_id.clone(),
                    simhash: value,
                });
                report.new_clusters += 1;
                cluster_id
            }
        };
        sqlx::query(
            "INSERT INTO dedup_memberships (program_id, cluster_id, observation_id, joined_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(program_id)
        .bind(&cluster_id)
        .bind(&observation_id)
        .bind(now_sql)
        .execute(&mut *tx)
        .await?;
        report.placed += 1;
    }
    tx.commit().await?;
    Ok(report)
}

/// Reverse a false merge: close the live membership and record who decided it. The
/// observation stays untouched and is placed elsewhere by the next rebuild.
pub async fn split_dom_membership(
    pool: &SqlitePool,
    program_id: &str,
    cluster_id: &str,
    observation_id: &str,
    reviewer: &str,
    now: u64,
) -> Result<(), StorageError> {
    if reviewer.is_empty()
        || reviewer.len() > MAX_REVIEWER_BYTES
        || !reviewer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
    {
        return Err(StorageError::InvalidReviewer);
    }
    let now_sql = i64::try_from(now)?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let closed = sqlx::query(
        "UPDATE dedup_memberships SET removed_at = ?
         WHERE program_id = ? AND cluster_id = ? AND observation_id = ? AND removed_at IS NULL
         AND joined_at <= ?
         AND cluster_id IN (SELECT id FROM dedup_clusters WHERE algorithm_version = ?)",
    )
    .bind(now_sql)
    .bind(program_id)
    .bind(cluster_id)
    .bind(observation_id)
    .bind(now_sql)
    .bind(DOM_CLUSTER_VERSION)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if closed != 1 {
        return Err(StorageError::NoLiveMembership);
    }
    sqlx::query(
        "INSERT INTO dedup_overrides (id, program_id, cluster_id, observation_id, decision, reviewer, decided_at)
         VALUES (?, ?, ?, ?, 'split', ?, ?)",
    )
    .bind(stable_id(
        "dom-split",
        &[program_id, cluster_id, observation_id, &now.to_string()],
    ))
    .bind(program_id)
    .bind(cluster_id)
    .bind(observation_id)
    .bind(reviewer)
    .bind(now_sql)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
