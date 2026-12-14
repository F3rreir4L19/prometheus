//! Persistence of offline web inventory runs (ADR 0007, M3b). A run records presence and
//! content of allowed endpoints only. It never confirms absence.

use domain::{
    AssetId, DeltaDetected, DeltaKind, ObservationId, ToolRunId, WebCollector, WebEndpoint,
};
use scope_engine::ScopeEngine;
use serde::{Deserialize, Serialize};
use sqlx::{SqliteConnection, SqlitePool};

use crate::{
    passive::{ensure_published_head, run_id, validate_run_key},
    stable_id, PassiveRunResult, StorageError,
};

pub const MAX_WEB_ENDPOINTS: usize = 20_000;
// SHA-256 of `prometheus:katana-import:v1`, the built-in katana JSONL reader contract.
const KATANA_CONTRACT_SHA256: &str =
    "af09f74a85d7a9fcd88074655637b2592485ad5de378429831796c43581aecad";
// SHA-256 of `prometheus:har-import:v1`, the built-in HAR reader contract.
const HAR_CONTRACT_SHA256: &str =
    "68caf33dcd6f68c6300bb9aa0fd73dfa611d19523195e1340f0f2bc12e3d3728";

/// Aggregate counts of records that never reached storage.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct WebRunAudit {
    pub denied: usize,
    pub unknown: usize,
    pub malformed: usize,
    pub refused: usize,
}

#[derive(Clone, Copy)]
pub struct WebRunInput<'a> {
    pub run_key: &'a str,
    pub observed_at: u64,
    pub collector: WebCollector,
    pub endpoints: &'a [WebEndpoint],
    pub audit: WebRunAudit,
}

/// Revalidate every endpoint under the write lock and commit the run against the published head.
/// An exact retry returns the original deltas.
pub async fn record_web_run(
    pool: &SqlitePool,
    engine: &ScopeEngine,
    input: WebRunInput<'_>,
    clock: impl Fn() -> Result<u64, StorageError>,
) -> Result<PassiveRunResult, StorageError> {
    validate_run_key(input.run_key)?;
    if input.endpoints.len() > MAX_WEB_ENDPOINTS {
        return Err(StorageError::InventoryLimit);
    }
    if !input.endpoints.iter().all(valid_endpoint) {
        return Err(StorageError::UnauthorizedEndpoint);
    }
    let snapshot = engine.snapshot();
    let validity = snapshot.valid_from..snapshot.expires_at;
    let collector = input.collector.as_str();
    let run_id = run_id(engine, collector, input.run_key);
    let digest = engine.source_hash().to_hex();
    let input_hash = blake3::hash(&serde_json::to_vec(&(
        digest.as_str(),
        collector,
        input.observed_at,
        replay_view(input.endpoints)?,
        input.audit,
    ))?)
    .to_hex();
    let observed_at_sql = i64::try_from(input.observed_at)?;

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let now = clock()?;
    ensure_published_head(&mut tx, engine, now).await?;
    if !validity.contains(&input.observed_at) || input.observed_at > now {
        return Err(StorageError::InvalidObservationTime);
    }
    let action = input.collector.action();
    if input.endpoints.iter().any(|endpoint| {
        !engine
            .evaluate(&snapshot.id, now, action, &endpoint.scope_url)
            .is_allowed()
    }) {
        return Err(StorageError::UnauthorizedEndpoint);
    }

    let existing: Option<(String, String)> =
        sqlx::query_as("SELECT input_hash, deltas_json FROM web_runs WHERE id = ?")
            .bind(&run_id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some((existing_hash, deltas_json)) = existing {
        if existing_hash != input_hash.as_str() {
            return Err(StorageError::RunCollision);
        }
        let deltas = serde_json::from_str(&deltas_json)?;
        if !validity.contains(&clock()?) {
            return Err(StorageError::InactiveScope);
        }
        tx.commit().await?;
        return Ok(PassiveRunResult {
            run_id: ToolRunId(run_id),
            deltas,
            replayed: true,
        });
    }
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT MAX(observed_at) FROM web_runs WHERE program_id = ? AND collector = ?",
    )
    .bind(&snapshot.program_id.0)
    .bind(collector)
    .fetch_one(&mut *tx)
    .await?;
    if last.is_some_and(|last| observed_at_sql <= last) {
        return Err(StorageError::NonMonotonicRun);
    }

    let write = WebWrite {
        engine,
        run_id: &run_id,
        collector: input.collector,
        observed_at: input.observed_at,
        observed_at_sql,
    };
    let now_sql = i64::try_from(now)?;
    write
        .write_tool_run(&mut tx, now_sql, input.endpoints.len(), input.audit)
        .await?;
    let mut deltas = Vec::new();
    for endpoint in input.endpoints {
        if let Some(delta) = write.record_endpoint(&mut tx, endpoint).await? {
            deltas.push(delta);
        }
    }
    sqlx::query(
        "INSERT INTO web_runs (
             id, program_id, scope_snapshot_id, collector, observed_at, input_hash, audit_json, deltas_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&run_id)
    .bind(&snapshot.program_id.0)
    .bind(&snapshot.id.0)
    .bind(collector)
    .bind(observed_at_sql)
    .bind(input_hash.as_str())
    .bind(serde_json::to_string(&input.audit)?)
    .bind(serde_json::to_string(&deltas)?)
    .execute(&mut *tx)
    .await?;
    if !validity.contains(&clock()?) {
        return Err(StorageError::InactiveScope);
    }
    tx.commit().await?;
    Ok(PassiveRunResult {
        run_id: ToolRunId(run_id),
        deltas,
        replayed: false,
    })
}

fn valid_endpoint(endpoint: &WebEndpoint) -> bool {
    let bounded = |text: &str, max: usize| !text.is_empty() && text.len() <= max;
    bounded(&endpoint.scope_url, 8 * 1024)
        && bounded(&endpoint.origin, 512)
        && bounded(&endpoint.route, 8 * 1024)
        && endpoint.param_signature.len() <= 4 * 1024
        && bound_to_scope_url(endpoint)
        && lower_hex64(&endpoint.content_hash)
        && endpoint.structural_hash.as_deref().is_none_or(lower_hex64)
        && endpoint.structural_hash.is_some() == endpoint.dom_algorithm.is_some()
        && (endpoint.simhash.is_none() || endpoint.structural_hash.is_some())
        && endpoint.dom_truncated.is_some() == endpoint.dom_algorithm.is_some()
        && !(endpoint.dom_truncated == Some(true) && endpoint.simhash.is_some())
}

/// Fields that derive from the hashed content under a versioned algorithm stay out of the replay
/// digest, so runs recorded before they existed remain replayable.
const DERIVED_FIELDS: [&str; 4] = [
    "structural_hash",
    "simhash",
    "dom_algorithm",
    "dom_truncated",
];

fn replay_view(endpoints: &[WebEndpoint]) -> Result<serde_json::Value, StorageError> {
    let mut view = serde_json::to_value(endpoints)?;
    if let Some(items) = view.as_array_mut() {
        for item in items
            .iter_mut()
            .filter_map(serde_json::Value::as_object_mut)
        {
            for field in DERIVED_FIELDS {
                item.remove(field);
            }
        }
    }
    Ok(view)
}

fn lower_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The stored origin and route must describe the URL that was authorized: the scope URL is
/// `origin + path`, and the route is `METHOD origin path` where each redaction placeholder
/// stands for at least one character of a single path segment.
fn bound_to_scope_url(endpoint: &WebEndpoint) -> bool {
    let origin = endpoint.origin.as_str();
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || authority.contains(['/', '?', '#', ' ', '@'])
    {
        return false;
    }
    let Some(path) = endpoint.scope_url.strip_prefix(origin) else {
        return false;
    };
    let Some(route_path) = endpoint
        .route
        .strip_prefix(endpoint.method.as_str())
        .and_then(|rest| rest.strip_prefix(' '))
        .and_then(|rest| rest.strip_prefix(origin))
    else {
        return false;
    };
    path.starts_with('/') && !path.contains(['?', '#', ' ']) && matches_redacted(route_path, path)
}

const PLACEHOLDERS: [&str; 4] = ["[email]", "[jwt]", "[hex]", "[token]"];

fn matches_redacted(pattern: &str, path: &str) -> bool {
    let mut pieces: Vec<Option<&str>> = Vec::new();
    let mut rest = pattern;
    while !rest.is_empty() {
        let next = PLACEHOLDERS
            .iter()
            .filter_map(|placeholder| rest.find(placeholder).map(|at| (at, placeholder.len())))
            .min();
        match next {
            Some((at, len)) => {
                if at > 0 {
                    pieces.push(Some(&rest[..at]));
                }
                pieces.push(None);
                rest = &rest[at + len..];
            }
            None => {
                pieces.push(Some(rest));
                rest = "";
            }
        }
    }
    // reachable[j]: the pieces consumed so far can end at byte j of the path.
    let bytes = path.as_bytes();
    let mut reachable = vec![false; bytes.len() + 1];
    reachable[0] = true;
    for piece in pieces {
        let mut next = vec![false; bytes.len() + 1];
        for start in (0..=bytes.len()).filter(|&j| reachable[j]) {
            match piece {
                Some(literal) => {
                    if path.as_bytes()[start..].starts_with(literal.as_bytes()) {
                        next[start + literal.len()] = true;
                    }
                }
                None => {
                    for end in start + 1..=bytes.len() {
                        if bytes[end - 1] == b'/' {
                            break;
                        }
                        next[end] = true;
                    }
                }
            }
        }
        reachable = next;
    }
    reachable[bytes.len()]
}

struct WebWrite<'a> {
    engine: &'a ScopeEngine,
    run_id: &'a str,
    collector: WebCollector,
    observed_at: u64,
    observed_at_sql: i64,
}

impl WebWrite<'_> {
    async fn write_tool_run(
        &self,
        connection: &mut SqliteConnection,
        now: i64,
        present_count: usize,
        audit: WebRunAudit,
    ) -> Result<(), StorageError> {
        let snapshot_id = &self.engine.snapshot_id().0;
        let (action, sha256, subject) = match self.collector {
            WebCollector::KatanaImport => (
                "crawl",
                KATANA_CONTRACT_SHA256,
                "built_in_katana_import_contract",
            ),
            WebCollector::HarImport => {
                ("http", HAR_CONTRACT_SHA256, "built_in_har_import_contract")
            }
        };
        let job_id = stable_id("web-job", &[self.run_id]);
        let decision_id = stable_id("web-allow", &[self.run_id]);
        sqlx::query(
            "INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision)
             VALUES (?, ?, ?, 'web_ingest_gate', 'ALLOW')",
        )
        .bind(&decision_id)
        .bind(snapshot_id)
        .bind(now)
        .execute(&mut *connection)
        .await?;
        sqlx::query(
            "INSERT INTO jobs (id, scope_snapshot_id, action, policy_decision_id) VALUES (?, ?, ?, ?)",
        )
        .bind(&job_id)
        .bind(snapshot_id)
        .bind(action)
        .bind(&decision_id)
        .execute(&mut *connection)
        .await?;
        let metadata = serde_json::json!({
            "completeness": "partial",
            "present_count": present_count,
            "sha256_subject": subject,
            "audit": audit,
        });
        sqlx::query(
            "INSERT INTO tool_runs (
                 id, job_id, tool, tool_version, tool_sha256, scope_snapshot_id,
                 policy_decision_id, started_at, finished_at, exit_metadata_json
             ) VALUES (?, ?, ?, '1', ?, ?, ?, ?, ?, ?)",
        )
        .bind(self.run_id)
        .bind(&job_id)
        .bind(self.collector.as_str())
        .bind(sha256)
        .bind(snapshot_id)
        .bind(&decision_id)
        .bind(now)
        .bind(now)
        .bind(metadata.to_string())
        .execute(&mut *connection)
        .await?;
        for (decision, count) in [("DENY", audit.denied), ("UNKNOWN", audit.unknown)] {
            if count == 0 {
                continue;
            }
            sqlx::query(
                "INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision, details_json)
                 VALUES (?, ?, ?, 'web_candidate_gate', ?, ?)",
            )
            .bind(stable_id("web-candidate-gate", &[self.run_id, decision]))
            .bind(snapshot_id)
            .bind(now)
            .bind(decision)
            .bind(serde_json::json!({"count": count, "tool_run_id": self.run_id}).to_string())
            .execute(&mut *connection)
            .await?;
        }
        Ok(())
    }

    async fn upsert_asset(
        &self,
        connection: &mut SqliteConnection,
        kind: &str,
        key: &str,
    ) -> Result<(String, bool), StorageError> {
        let program_id = &self.engine.snapshot().program_id.0;
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM assets WHERE program_id = ? AND kind = ? AND canonical_key = ?",
        )
        .bind(program_id)
        .bind(kind)
        .bind(key)
        .fetch_optional(&mut *connection)
        .await?;
        let new = existing.is_none();
        let id = existing.unwrap_or_else(|| stable_id(kind, &[program_id, key]));
        sqlx::query(
            "INSERT INTO assets (id, program_id, kind, canonical_key, first_seen_at, last_seen_at)
             VALUES (?, ?, ?, ?, ?5, ?5)
             ON CONFLICT (program_id, kind, canonical_key) DO UPDATE SET
                first_seen_at = MIN(first_seen_at, excluded.first_seen_at),
                last_seen_at = MAX(last_seen_at, excluded.last_seen_at)",
        )
        .bind(&id)
        .bind(program_id)
        .bind(kind)
        .bind(key)
        .bind(self.observed_at_sql)
        .execute(&mut *connection)
        .await?;
        Ok((id, new))
    }

    async fn record_endpoint(
        &self,
        connection: &mut SqliteConnection,
        endpoint: &WebEndpoint,
    ) -> Result<Option<DeltaDetected>, StorageError> {
        let snapshot = self.engine.snapshot();
        let (origin_id, _) = self
            .upsert_asset(connection, "web_origin", &endpoint.origin)
            .await?;
        let key = endpoint.canonical_key();
        let (asset_id, new_asset) = self.upsert_asset(connection, "endpoint", &key).await?;
        sqlx::query(
            "INSERT INTO endpoints (id, web_asset_id, canonical_route, route_shape, param_signature)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (web_asset_id, canonical_route, param_signature)
             DO UPDATE SET route_shape = excluded.route_shape",
        )
        .bind(&asset_id)
        .bind(&origin_id)
        .bind(&endpoint.route)
        .bind(&endpoint.route_shape)
        .bind(&endpoint.param_signature)
        .execute(&mut *connection)
        .await?;

        let previous: Option<Option<String>> = sqlx::query_scalar(
            "SELECT exact_hash FROM observations WHERE asset_id = ? AND collector = ?
             ORDER BY observed_at DESC, id DESC LIMIT 1",
        )
        .bind(&asset_id)
        .bind(self.collector.as_str())
        .fetch_optional(&mut *connection)
        .await?;

        let observation_id = stable_id("web-observation", &[self.run_id, &asset_id]);
        let metadata = serde_json::json!({
            "method": endpoint.method,
            "status": endpoint.status,
            "content_class": endpoint.content_class,
            "body": endpoint.body,
            "route_shape": endpoint.route_shape,
            "route_shape_id": endpoint.route_shape_id,
            "route_algorithm": endpoint.route_algorithm,
            "redaction_profile": endpoint.redaction_profile,
            "dom_algorithm": endpoint.dom_algorithm,
            "dom_truncated": endpoint.dom_truncated,
        });
        sqlx::query(
            "INSERT INTO observations (
                 id, program_id, asset_id, scope_snapshot_id, observed_at, collector,
                 status, metadata_json, exact_hash, structural_hash, simhash, tool_run_id
             ) VALUES (?, ?, ?, ?, ?, ?, 'present', ?, ?, ?, ?, ?)",
        )
        .bind(&observation_id)
        .bind(&snapshot.program_id.0)
        .bind(&asset_id)
        .bind(&snapshot.id.0)
        .bind(self.observed_at_sql)
        .bind(self.collector.as_str())
        .bind(metadata.to_string())
        .bind(&endpoint.content_hash)
        .bind(endpoint.structural_hash.as_deref())
        .bind(
            endpoint
                .simhash
                .map(|simhash| simhash.to_be_bytes().to_vec()),
        )
        .bind(self.run_id)
        .execute(&mut *connection)
        .await?;

        let kind = if new_asset {
            Some(DeltaKind::NewAsset)
        } else {
            match previous {
                Some(Some(hash)) if hash != endpoint.content_hash => Some(DeltaKind::ChangedAsset),
                _ => None,
            }
        };
        let Some(kind) = kind else {
            return Ok(None);
        };
        let observation_id = ObservationId(observation_id);
        let delta = DeltaDetected {
            kind,
            scope_snapshot_id: snapshot.id.clone(),
            asset_id: Some(AssetId(asset_id)),
            observation_id: Some(observation_id.clone()),
            occurred_at: self.observed_at,
        };
        sqlx::query(
            "INSERT INTO audit_events (id, scope_snapshot_id, occurred_at, event_type, decision, details_json)
             VALUES (?, ?, ?, ?, 'ALLOW', ?)",
        )
        .bind(stable_id("web-delta", &[&observation_id.0, kind.as_str()]))
        .bind(&snapshot.id.0)
        .bind(self.observed_at_sql)
        .bind(kind.as_str())
        .bind(serde_json::json!({"delta": delta, "tool_run_id": self.run_id}).to_string())
        .execute(&mut *connection)
        .await?;
        Ok(Some(delta))
    }
}
