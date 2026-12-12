//! Analytical route shapes (ADR 0007). A shape groups observed URLs for triage. It never
//! authorizes a destination: templates contain whitespace, which the Scope Engine rejects.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use thiserror::Error;
use url::Url;

use crate::redact::redact_text;

pub const ROUTE_SHAPE_VERSION: &str = "route-shape/1";
pub const MAX_URL_BYTES: usize = 8 * 1024;
const MAX_SEGMENTS: usize = 64;
const MAX_QUERY_KEYS: usize = 64;
const SLUG_MIN_DISTINCT: usize = 8;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteError {
    #[error("URL exceeds the length limit")]
    TooLong,
    #[error("only http and https URLs have route shapes")]
    UnsupportedScheme,
    #[error("URL cannot be parsed")]
    InvalidUrl,
    #[error("path is ambiguous or uses unsupported characters")]
    AmbiguousPath,
    #[error("path has too many segments")]
    TooManySegments,
    #[error("query has too many distinct parameter names")]
    TooManyQueryKeys,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Segment {
    Literal(String),
    Shaped(String),
}

impl Segment {
    fn text(&self) -> &str {
        match self {
            Self::Literal(text) | Self::Shaped(text) => text,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteShape {
    origin: String,
    segments: Vec<Segment>,
    query_keys: BTreeSet<String>,
}

impl RouteShape {
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn query_keys(&self) -> impl Iterator<Item = &str> {
        self.query_keys.iter().map(String::as_str)
    }

    pub fn algorithm_version(&self) -> &'static str {
        ROUTE_SHAPE_VERSION
    }

    /// `scheme://host[:port] /path/{marker}?key&key`. The space after the origin makes the
    /// template unparseable as a target, even when the path has no marker.
    pub fn template(&self) -> String {
        let mut out = self.origin.clone();
        out.push_str(" /");
        out.push_str(
            &self
                .segments
                .iter()
                .map(Segment::text)
                .collect::<Vec<_>>()
                .join("/"),
        );
        if !self.query_keys.is_empty() {
            out.push('?');
            out.push_str(
                &self
                    .query_keys
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }
        out
    }

    /// Stable ID of the template under this algorithm version.
    pub fn shape_id(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ROUTE_SHAPE_VERSION.as_bytes());
        hasher.update(b"\n");
        hasher.update(self.template().as_bytes());
        hasher.finalize().to_hex()[..32].to_owned()
    }
}

/// Shape one observed URL using only per-segment syntactic evidence.
pub fn shape_url(raw: &str) -> Result<RouteShape, RouteError> {
    if raw.len() > MAX_URL_BYTES {
        return Err(RouteError::TooLong);
    }
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://").ok_or(RouteError::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(RouteError::UnsupportedScheme);
    }
    // Check the path as written, before WHATWG normalization can rewrite it.
    // A backslash before the first slash would hide the path from the checks below.
    if raw.contains('\\') {
        return Err(RouteError::AmbiguousPath);
    }
    let rest = rest.split('#').next().unwrap_or_default();
    let raw_path = match rest.find(['/', '?']) {
        Some(start) => rest[start..].split('?').next().unwrap_or_default(),
        None => "",
    };
    if raw_path.contains("//")
        || raw_path
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
        || !raw_path.bytes().all(safe_path_byte)
    {
        return Err(RouteError::AmbiguousPath);
    }

    let url = Url::parse(raw).map_err(|_| RouteError::InvalidUrl)?;
    let host = url.host_str().ok_or(RouteError::InvalidUrl)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RouteError::InvalidUrl);
    }
    let mut origin = format!("{}://{host}", url.scheme());
    if let Some(port) = url.port() {
        origin.push_str(&format!(":{port}"));
    }

    let path = url.path().strip_prefix('/').unwrap_or(url.path());
    let segments: Vec<Segment> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').map(classify_segment).collect()
    };
    if segments.len() > MAX_SEGMENTS {
        return Err(RouteError::TooManySegments);
    }

    let mut query_keys = BTreeSet::new();
    for (key, _) in url.query_pairs() {
        let safe = !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.[]".contains(&b));
        query_keys.insert(if safe {
            redact_text(&key)
        } else {
            "{key}".to_owned()
        });
        // A truncated set would merge routes that differ only in later parameters.
        if query_keys.len() > MAX_QUERY_KEYS {
            return Err(RouteError::TooManyQueryKeys);
        }
    }

    Ok(RouteShape {
        origin,
        segments,
        query_keys,
    })
}

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct CohortCounts {
    pub shaped: usize,
    pub refused: usize,
    pub distinct_shapes: usize,
}

#[derive(Debug)]
pub struct CohortShapes {
    /// One entry per input, in input order, so each URL keeps its association.
    pub shapes: Vec<Result<RouteShape, RouteError>>,
    pub counts: CohortCounts,
}

/// Shape a cohort of URLs. Besides per-segment rules, a position becomes `{slug}` only when
/// routes with the same origin, depth and prefix show enough distinct, slug-like literals there.
pub fn shape_cohort<'a>(urls: impl IntoIterator<Item = &'a str>) -> CohortShapes {
    let mut shapes: Vec<_> = urls.into_iter().map(shape_url).collect();
    let max_depth = shapes
        .iter()
        .flatten()
        .map(|shape| shape.segments.len())
        .max()
        .unwrap_or(0);

    for position in 0..max_depth {
        // (origin, depth, prefix) -> distinct literal values at `position`.
        let mut groups: BTreeMap<(String, usize, String), BTreeSet<String>> = BTreeMap::new();
        let mut mixed: BTreeSet<(String, usize, String)> = BTreeSet::new();
        for shape in shapes.iter().flatten() {
            let Some(segment) = shape.segments.get(position) else {
                continue;
            };
            let key = group_key(shape, position);
            if let Segment::Literal(value) = segment {
                if !slug_like(value) {
                    mixed.insert(key.clone());
                }
                groups.entry(key).or_default().insert(value.clone());
            }
        }
        let slug_groups: BTreeSet<_> = groups
            .into_iter()
            .filter(|(key, values)| values.len() >= SLUG_MIN_DISTINCT && !mixed.contains(key))
            .map(|(key, _)| key)
            .collect();
        for shape in shapes.iter_mut().flatten() {
            if shape.segments.len() > position
                && matches!(shape.segments[position], Segment::Literal(_))
                && slug_groups.contains(&group_key(shape, position))
            {
                shape.segments[position] = Segment::Shaped("{slug}".to_owned());
            }
        }
    }

    let mut counts = CohortCounts::default();
    let mut distinct = BTreeSet::new();
    for shape in &shapes {
        match shape {
            Ok(shape) => {
                counts.shaped += 1;
                distinct.insert(shape.template());
            }
            Err(_) => counts.refused += 1,
        }
    }
    counts.distinct_shapes = distinct.len();
    CohortShapes { shapes, counts }
}

fn group_key(shape: &RouteShape, position: usize) -> (String, usize, String) {
    let prefix = shape.segments[..position]
        .iter()
        .map(Segment::text)
        .collect::<Vec<_>>()
        .join("/");
    (shape.origin.clone(), shape.segments.len(), prefix)
}

fn safe_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&byte)
}

fn classify_segment(segment: &str) -> Segment {
    if segment.is_empty() || is_semver(segment) {
        return Segment::Literal(segment.to_owned());
    }

    let pieces: Vec<&str> = segment.split('.').collect();
    let last = pieces.len() - 1;
    let mut changed = false;
    let shaped: Vec<String> = pieces
        .iter()
        .enumerate()
        .map(|(index, piece)| {
            let is_extension = index == last && last > 0 && is_extension(piece);
            match (!is_extension).then(|| marker(piece)).flatten() {
                Some(marker) => {
                    changed = true;
                    marker.to_owned()
                }
                None => (*piece).to_owned(),
            }
        })
        .collect();
    // Literals that `web-body/1` treats as secrets never survive into a template.
    let joined = shaped.join(".");
    let redacted = redact_text(&joined);
    if changed || redacted != joined {
        Segment::Shaped(redacted)
    } else {
        Segment::Literal(segment.to_owned())
    }
}

fn marker(token: &str) -> Option<&'static str> {
    if is_uuid(token) {
        Some("{uuid}")
    } else if is_date(token) {
        Some("{date}")
    } else if is_mixed_hex(token) && matches!(token.len(), 32 | 40 | 64) {
        Some("{hash}")
    } else if is_mixed_hex(token) && token.len() >= 16 {
        Some("{hex}")
    } else if is_int(token) {
        Some("{int}")
    } else if is_opaque(token) {
        Some("{opaque}")
    } else {
        None
    }
}

fn is_uuid(token: &str) -> bool {
    let groups: Vec<&str> = token.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_date(token: &str) -> bool {
    let digits: String = match token.len() {
        10 if token.as_bytes()[4] == b'-' && token.as_bytes()[7] == b'-' => {
            token.chars().filter(|c| *c != '-').collect()
        }
        8 => token.to_owned(),
        _ => return false,
    };
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let number = |range: std::ops::Range<usize>| digits[range].parse::<u32>().unwrap_or(0);
    (1900..=2099).contains(&number(0..4))
        && (1..=12).contains(&number(4..6))
        && (1..=31).contains(&number(6..8))
}

fn is_int(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_digit())
        && !(token.len() == 4 && (1900..=2099).contains(&token.parse::<u32>().unwrap_or(0)))
}

fn is_mixed_hex(token: &str) -> bool {
    token.bytes().all(|b| b.is_ascii_hexdigit())
        && token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_alphabetic())
}

fn is_opaque(token: &str) -> bool {
    token.len() >= 20
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_lowercase())
        && token.bytes().any(|b| b.is_ascii_digit())
}

/// `1.2`, `v1.2.3`, `1.2.3-rc.1` and `1.2.3+build.5` stay literal.
fn is_semver(token: &str) -> bool {
    let token = token.strip_prefix('v').unwrap_or(token);
    let (token, build) = match token.split_once('+') {
        Some((core, build)) => (core, Some(build)),
        None => (token, None),
    };
    let (core, prerelease) = match token.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (token, None),
    };
    let label = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    core.contains('.')
        && core
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && prerelease.is_none_or(label)
        && build.is_none_or(label)
}

fn is_extension(token: &str) -> bool {
    (1..=5).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_lowercase())
}

fn slug_like(value: &str) -> bool {
    value.len() >= 3
        && value.contains('-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
