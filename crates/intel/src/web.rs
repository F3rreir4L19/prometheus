//! Offline import of katana JSONL and HAR 1.2 artifacts into redacted endpoint observations
//! (ADR 0007). Nothing here performs network I/O. Every URL is checked against the snapshot
//! for the action that produced it, and only allowed URLs leave this module.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use domain::{ScopeSnapshotId, WebCollector, WebEndpoint};
use scope_engine::ScopeEngine;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::route::{shape_cohort, ROUTE_SHAPE_VERSION};

pub const MAX_WEB_INPUT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_WEB_RECORDS: usize = 20_000;
pub const MAX_HASHED_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const REDACTION_PROFILE: &str = "web-body/1";

#[derive(Debug, Error, Eq, PartialEq)]
pub enum WebInputError {
    #[error("web artifact exceeds the 64 MiB limit")]
    InputLimit,
    #[error("web artifact has more than {MAX_WEB_RECORDS} records")]
    RecordLimit,
    #[error("HAR document is not valid HAR 1.2 JSON")]
    InvalidHar,
}

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct WebImportCounts {
    pub records: usize,
    pub allowed: usize,
    pub denied: usize,
    pub unknown: usize,
    /// Lines or entries that could not be parsed, or carried an invalid method.
    pub malformed: usize,
    /// Allowed URLs without a route shape (ambiguous path).
    pub refused: usize,
    pub duplicates: usize,
    /// Same endpoint with different content in one artifact; the first is kept.
    pub conflicting: usize,
    pub bodies_hashed: usize,
    pub bodies_skipped: usize,
    pub endpoints: usize,
    pub distinct_shapes: usize,
}

#[derive(Debug)]
pub struct WebImport {
    pub collector: WebCollector,
    pub endpoints: Vec<WebEndpoint>,
    pub counts: WebImportCounts,
}

enum Body {
    Absent,
    Text(String),
    Binary,
}

struct RawRecord {
    method: String,
    url: String,
    status: Option<u16>,
    content_type: Option<String>,
    body: Body,
}

// --- katana JSONL ------------------------------------------------------------------------------

#[derive(Deserialize)]
struct KatanaLine {
    request: Option<KatanaRequest>,
    response: Option<KatanaResponse>,
}

#[derive(Deserialize)]
struct KatanaRequest {
    #[serde(default)]
    method: Option<String>,
    endpoint: String,
}

#[derive(Deserialize)]
struct KatanaResponse {
    #[serde(default)]
    status_code: Option<u16>,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    xhr_requests: Vec<KatanaRequest>,
    #[serde(default)]
    forms: Vec<KatanaForm>,
}

#[derive(Deserialize)]
struct KatanaForm {
    #[serde(default)]
    method: Option<String>,
    action: String,
    #[serde(default)]
    parameters: Vec<String>,
}

pub fn import_katana(
    input: &[u8],
    engine: &ScopeEngine,
    snapshot: &ScopeSnapshotId,
    now: u64,
) -> Result<WebImport, WebInputError> {
    if input.len() > MAX_WEB_INPUT_BYTES {
        return Err(WebInputError::InputLimit);
    }
    let mut records = Vec::new();
    let mut malformed = 0;
    for line in input.split(|byte| *byte == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(parsed) = serde_json::from_slice::<KatanaLine>(line) else {
            malformed += 1;
            continue;
        };
        let Some(request) = parsed.request else {
            malformed += 1;
            continue;
        };
        let response = parsed.response;
        let (status, content_type, body) = match &response {
            Some(response) => (
                response.status_code,
                response.headers.get("content-type").cloned(),
                response.body.clone().map_or(Body::Absent, Body::Text),
            ),
            None => (None, None, Body::Absent),
        };
        records.push(RawRecord {
            method: request.method.unwrap_or_else(|| "GET".into()),
            url: request.endpoint,
            status,
            content_type,
            body,
        });
        if let Some(response) = response {
            for xhr in response.xhr_requests {
                records.push(RawRecord {
                    method: xhr.method.unwrap_or_else(|| "GET".into()),
                    url: xhr.endpoint,
                    status: None,
                    content_type: None,
                    body: Body::Absent,
                });
            }
            for form in response.forms {
                records.push(RawRecord {
                    method: form.method.unwrap_or_else(|| "GET".into()),
                    url: with_parameter_names(&form.action, &form.parameters),
                    status: None,
                    content_type: None,
                    body: Body::Absent,
                });
            }
        }
        if records.len() > MAX_WEB_RECORDS {
            return Err(WebInputError::RecordLimit);
        }
    }
    Ok(normalize(
        WebCollector::KatanaImport,
        records,
        malformed,
        engine,
        snapshot,
        now,
    ))
}

/// Form parameters become empty query values so their names reach the parameter signature.
fn with_parameter_names(action: &str, parameters: &[String]) -> String {
    match Url::parse(action) {
        Ok(mut url) if !parameters.is_empty() => {
            {
                let mut pairs = url.query_pairs_mut();
                for name in parameters {
                    pairs.append_pair(name, "");
                }
            }
            url.to_string()
        }
        _ => action.to_owned(),
    }
}

// --- HAR 1.2 -----------------------------------------------------------------------------------

#[derive(Deserialize)]
struct Har {
    log: HarLog,
}

#[derive(Deserialize)]
struct HarLog {
    entries: Vec<HarEntry>,
}

#[derive(Deserialize)]
struct HarEntry {
    request: HarRequest,
    response: Option<HarResponse>,
}

#[derive(Deserialize)]
struct HarRequest {
    method: String,
    url: String,
}

#[derive(Deserialize)]
struct HarResponse {
    status: i64,
    #[serde(default)]
    content: Option<HarContent>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarContent {
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
}

pub fn import_har(
    input: &[u8],
    engine: &ScopeEngine,
    snapshot: &ScopeSnapshotId,
    now: u64,
) -> Result<WebImport, WebInputError> {
    if input.len() > MAX_WEB_INPUT_BYTES {
        return Err(WebInputError::InputLimit);
    }
    let har: Har = serde_json::from_slice(input).map_err(|_| WebInputError::InvalidHar)?;
    if har.log.entries.len() > MAX_WEB_RECORDS {
        return Err(WebInputError::RecordLimit);
    }
    let records = har
        .log
        .entries
        .into_iter()
        .map(|entry| {
            let response = entry.response;
            // HAR uses status 0 for requests without a response.
            let status = response
                .as_ref()
                .and_then(|r| u16::try_from(r.status).ok())
                .filter(|status| *status > 0);
            let content = response.and_then(|r| r.content);
            let (content_type, body) = match content {
                Some(content) => {
                    let body = match (content.text, content.encoding.as_deref()) {
                        (Some(_), Some(encoding)) if encoding.eq_ignore_ascii_case("base64") => {
                            Body::Binary
                        }
                        (Some(text), _) => Body::Text(text),
                        (None, _) => Body::Absent,
                    };
                    (content.mime_type, body)
                }
                None => (None, Body::Absent),
            };
            RawRecord {
                method: entry.request.method,
                url: entry.request.url,
                status,
                content_type,
                body,
            }
        })
        .collect();
    Ok(normalize(
        WebCollector::HarImport,
        records,
        0,
        engine,
        snapshot,
        now,
    ))
}

// --- Normalization -----------------------------------------------------------------------------

fn normalize(
    collector: WebCollector,
    records: Vec<RawRecord>,
    malformed: usize,
    engine: &ScopeEngine,
    snapshot: &ScopeSnapshotId,
    now: u64,
) -> WebImport {
    let action = collector.action();
    let mut counts = WebImportCounts {
        records: records.len() + malformed,
        malformed,
        ..WebImportCounts::default()
    };

    let mut admitted = Vec::new();
    for mut record in records {
        record.url = record
            .url
            .trim()
            .split('#')
            .next()
            .unwrap_or_default()
            .to_owned();
        record.method = record.method.trim().to_ascii_uppercase();
        if record.method.is_empty()
            || record.method.len() > 10
            || !record.method.bytes().all(|b| b.is_ascii_uppercase())
        {
            counts.malformed += 1;
            continue;
        }
        let scope_target = record.url.split('?').next().unwrap_or_default();
        match engine
            .evaluate(snapshot, now, action, scope_target)
            .decision
        {
            domain::Decision::Allow => counts.allowed += 1,
            domain::Decision::Deny => {
                counts.denied += 1;
                continue;
            }
            domain::Decision::Unknown => {
                counts.unknown += 1;
                continue;
            }
        }
        admitted.push(record);
    }

    let cohort = shape_cohort(admitted.iter().map(|record| record.url.as_str()));
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut endpoints = Vec::new();
    let mut shapes = BTreeSet::new();
    for (record, shape) in admitted.into_iter().zip(cohort.shapes) {
        let Ok(shape) = shape else {
            counts.refused += 1;
            continue;
        };
        let Ok(url) = Url::parse(&record.url) else {
            counts.refused += 1;
            continue;
        };
        let (body_state, content_hash) = content_hash(&record);
        let endpoint = WebEndpoint {
            scope_url: record.url.split('?').next().unwrap_or_default().to_owned(),
            origin: shape.origin().to_owned(),
            route: format!(
                "{} {}{}",
                record.method,
                shape.origin(),
                redact_text(url.path())
            ),
            param_signature: shape.query_keys().collect::<Vec<_>>().join("&"),
            route_shape: shape.template(),
            route_shape_id: shape.shape_id(),
            route_algorithm: ROUTE_SHAPE_VERSION.to_owned(),
            content_hash,
            redaction_profile: REDACTION_PROFILE.to_owned(),
            method: record.method,
            status: record.status,
            content_class: content_class(record.content_type.as_deref(), url.path()).to_owned(),
            body: body_state.to_owned(),
        };
        match body_state {
            "hashed" => counts.bodies_hashed += 1,
            "absent" => {}
            _ => counts.bodies_skipped += 1,
        }
        let key = endpoint.canonical_key();
        match seen.get(&key) {
            Some(hash) if *hash == endpoint.content_hash => counts.duplicates += 1,
            Some(_) => counts.conflicting += 1,
            None => {
                seen.insert(key, endpoint.content_hash.clone());
                shapes.insert(endpoint.route_shape_id.clone());
                endpoints.push(endpoint);
            }
        }
    }
    counts.endpoints = endpoints.len();
    counts.distinct_shapes = shapes.len();
    WebImport {
        collector,
        endpoints,
        counts,
    }
}

fn content_hash(record: &RawRecord) -> (&'static str, String) {
    let (state, text) = match &record.body {
        Body::Absent => ("absent", None),
        Body::Binary => ("binary", None),
        Body::Text(text) if text.len() > MAX_HASHED_BODY_BYTES => ("too_large", None),
        Body::Text(text) => ("hashed", Some(redact_text(text))),
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(REDACTION_PROFILE.as_bytes());
    hasher.update(b"\0");
    hasher.update(
        record
            .status
            .map_or_else(|| "-".to_owned(), |s| s.to_string())
            .as_bytes(),
    );
    hasher.update(b"\0");
    hasher.update(state.as_bytes());
    hasher.update(b"\0");
    if let Some(text) = text {
        hasher.update(text.as_bytes());
    }
    (state, hasher.finalize().to_hex().to_string())
}

fn content_class(content_type: Option<&str>, path: &str) -> &'static str {
    let mime = content_type
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if mime.contains("javascript") || mime.contains("ecmascript") {
        "script"
    } else if mime == "text/html" || mime == "application/xhtml+xml" {
        "html"
    } else if mime.contains("json") {
        "json"
    } else if mime == "text/css" {
        "css"
    } else if !mime.is_empty() {
        "other"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "script"
    } else {
        "unknown"
    }
}

/// `web-body/1`: replace e-mails, JWTs, long hex runs and long mixed-case tokens.
pub fn redact_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || "-_.+/=@".contains(ch) {
            run.push(ch);
        } else {
            flush_run(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush_run(&mut run, &mut out);
    out
}

fn flush_run(run: &mut String, out: &mut String) {
    if run.is_empty() {
        return;
    }
    out.push_str(&redact_run(run));
    run.clear();
}

fn redact_run(run: &str) -> String {
    if is_email(run) {
        return "[email]".to_owned();
    }
    if run.starts_with("eyJ") && run.matches('.').count() == 2 {
        return "[jwt]".to_owned();
    }
    let mut out = String::with_capacity(run.len());
    let mut piece = String::new();
    for ch in run.chars() {
        if "./+=@".contains(ch) {
            out.push_str(&redact_piece(&piece));
            piece.clear();
            out.push(ch);
        } else {
            piece.push(ch);
        }
    }
    out.push_str(&redact_piece(&piece));
    out
}

fn redact_piece(piece: &str) -> String {
    let hex = piece.len() >= 32 && piece.bytes().all(|b| b.is_ascii_hexdigit());
    let token = piece.len() >= 24
        && piece.bytes().any(|b| b.is_ascii_uppercase())
        && piece.bytes().any(|b| b.is_ascii_lowercase())
        && piece.bytes().any(|b| b.is_ascii_digit());
    if hex {
        "[hex]".to_owned()
    } else if token {
        "[token]".to_owned()
    } else {
        piece.to_owned()
    }
}

fn is_email(run: &str) -> bool {
    let Some((local, domain)) = run.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
