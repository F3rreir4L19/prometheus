//! Offline normalization of official platform scope payloads into a reviewable version 1 document.
//!
//! Exclusions always win: an exclusion that cannot be compiled refuses the document unless the
//! operator explicitly accepts it, and an item whose placement is unknown becomes an exclusion.
//! Inclusions of unsupported or unknown types are held and never become rules.

use std::collections::{hash_map::Entry, HashMap};

use domain::{
    Action, Effect, PlatformKind, PlatformProvenance, ProgramId, ScopeRule, ScopeRuleId,
    ScopeSnapshot, ScopeSnapshotId, ScopeSource, TargetKind,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{canonicalize_target, target::Target, ScopeEngine, ScopeError};

pub const MAX_PLATFORM_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PLATFORM_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
const MAX_UNRESOLVED_REPORTED: usize = 64;

#[derive(Debug, Error)]
pub enum PlatformImportError {
    #[error("platform payload exceeds the 4 MiB limit")]
    PayloadLimit,
    #[error("platform payload does not match the expected format")]
    InvalidPayload,
    #[error("platform payload has further pages and is incomplete")]
    IncompletePagination,
    #[error("invalid external program identifier or origin")]
    InvalidIdentifier,
    #[error("platform payload belongs to another program")]
    ProgramMismatch,
    #[error("snapshot validity must be positive and at most 7 days")]
    InvalidValidity,
    #[error("item {0} appears twice with different contents")]
    ConflictingDuplicate(String),
    #[error("{} exclusion(s) cannot be compiled; review them or accept explicitly", .0.len())]
    UnresolvedExclusions(Vec<String>),
    #[error("normalized document failed scope validation: {0}")]
    Scope(#[from] ScopeError),
}

#[derive(Clone, Debug)]
pub struct PlatformImportOptions {
    pub platform: PlatformKind,
    pub program_id: ProgramId,
    pub snapshot_id: ScopeSnapshotId,
    pub external_program_id: String,
    /// `fixture` or the API path that was read.
    pub origin: String,
    pub valid_from: u64,
    pub expires_at: u64,
    pub supersedes_id: Option<ScopeSnapshotId>,
    /// Emit the document even if some exclusions cannot be compiled. They are listed in the audit.
    pub accept_unresolved_exclusions: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct PlatformImportAudit {
    pub allowed_rules: usize,
    pub denied_rules: usize,
    /// Items without a recognized placement, imported as exclusions.
    pub unknown_placement_denied: usize,
    /// Inclusions of unsupported or unknown asset types. Their targets stay `UNKNOWN`.
    pub held_inclusions: usize,
    /// Exclusions of non-web assets (mobile apps, hardware, source code).
    pub non_web_exclusions: usize,
    pub skipped_duplicates: usize,
    /// Provenance of exclusions accepted without a compiled rule.
    pub unresolved_exclusions: Vec<String>,
}

#[derive(Debug)]
pub struct PlatformImport {
    /// Version 1 JSON document for review and `publish-scope`.
    pub document: Vec<u8>,
    pub engine: ScopeEngine,
    pub audit: PlatformImportAudit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Placement {
    InScope,
    OutOfScope,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AssetClass {
    /// A web asset whose identifier may still be a domain, wildcard, URL, IP or CIDR.
    Web,
    Ip,
    Cidr,
    NonWeb,
    Other,
}

struct Item {
    source_id: String,
    placement: Placement,
    class: AssetClass,
    target: String,
    provenance: String,
}

#[derive(Serialize)]
struct Document<'a> {
    version: u32,
    snapshot: &'a ScopeSnapshot,
}

pub fn import_platform_payload(
    raw: &[u8],
    options: PlatformImportOptions,
) -> Result<PlatformImport, PlatformImportError> {
    if raw.len() > MAX_PLATFORM_PAYLOAD_BYTES {
        return Err(PlatformImportError::PayloadLimit);
    }
    if !valid_external_id(&options.external_program_id) || options.origin.is_empty() {
        return Err(PlatformImportError::InvalidIdentifier);
    }
    let ttl = options.expires_at.checked_sub(options.valid_from);
    if ttl.is_none_or(|ttl| ttl == 0 || ttl > MAX_PLATFORM_TTL_SECONDS) {
        return Err(PlatformImportError::InvalidValidity);
    }

    let items = match options.platform {
        PlatformKind::HackerOne => parse_hackerone(raw)?,
        PlatformKind::Bugcrowd => parse_bugcrowd(raw, &options.external_program_id)?,
        PlatformKind::Intigriti => parse_intigriti(raw)?,
    };

    let mut audit = PlatformImportAudit::default();
    let mut unresolved = Vec::new();
    let mut seen: HashMap<String, (Placement, AssetClass, String)> = HashMap::new();
    let mut rules = Vec::new();

    for item in items {
        match seen.entry(item.source_id.clone()) {
            Entry::Occupied(previous) => {
                if *previous.get() == (item.placement, item.class, item.target.clone()) {
                    audit.skipped_duplicates += 1;
                    continue;
                }
                return Err(PlatformImportError::ConflictingDuplicate(item.provenance));
            }
            Entry::Vacant(slot) => {
                slot.insert((item.placement, item.class, item.target.clone()));
            }
        }

        let effect = match item.placement {
            Placement::InScope => Effect::Allow,
            Placement::OutOfScope | Placement::Unknown => Effect::Deny,
        };
        let compiled = match (effect, item.class) {
            (_, AssetClass::NonWeb) => None,
            (Effect::Allow, AssetClass::Other) => None,
            (_, class) => compile_target(class, &item.target),
        };
        let Some((kind, target)) = compiled else {
            match (effect, item.class) {
                (Effect::Allow, _) => audit.held_inclusions += 1,
                (Effect::Deny, AssetClass::NonWeb) => audit.non_web_exclusions += 1,
                (Effect::Deny, _) => unresolved.push(item.provenance),
            }
            continue;
        };

        match (effect, item.placement) {
            (Effect::Allow, _) => audit.allowed_rules += 1,
            (Effect::Deny, Placement::Unknown) => audit.unknown_placement_denied += 1,
            (Effect::Deny, _) => audit.denied_rules += 1,
        }
        rules.push(ScopeRule {
            id: ScopeRuleId(rule_id(options.platform, &item.source_id)),
            effect,
            kind,
            target,
            actions: actions_for(effect, kind),
            provenance: Some(item.provenance),
        });
    }

    if !unresolved.is_empty() && !options.accept_unresolved_exclusions {
        unresolved.truncate(MAX_UNRESOLVED_REPORTED);
        return Err(PlatformImportError::UnresolvedExclusions(unresolved));
    }
    audit.unresolved_exclusions = unresolved;

    let snapshot = ScopeSnapshot {
        id: options.snapshot_id,
        program_id: options.program_id,
        source: ScopeSource::PlatformNative,
        platform: Some(PlatformProvenance {
            kind: options.platform,
            external_program_id: options.external_program_id,
            origin: options.origin,
            payload_blake3: blake3::hash(raw).to_hex().to_string(),
        }),
        valid_from: options.valid_from,
        expires_at: options.expires_at,
        supersedes_id: options.supersedes_id,
        passive_live: None,
        rules,
    };
    let mut document = serde_json::to_vec_pretty(&Document {
        version: 1,
        snapshot: &snapshot,
    })
    .map_err(|_| PlatformImportError::InvalidPayload)?;
    document.push(b'\n');
    let engine = ScopeEngine::from_yaml(&document)?;
    Ok(PlatformImport {
        document,
        engine,
        audit,
    })
}

/// Platform inclusions grant reviewable baseline actions only. Exclusions cover every action.
fn actions_for(effect: Effect, kind: TargetKind) -> Vec<Action> {
    match (effect, kind) {
        (Effect::Deny, _) => vec![
            Action::Passive,
            Action::Dns,
            Action::Http,
            Action::Crawl,
            Action::SafeScan,
            Action::Oob,
        ],
        (Effect::Allow, TargetKind::Domain | TargetKind::Wildcard) => {
            vec![Action::Passive, Action::Dns, Action::Http]
        }
        (Effect::Allow, TargetKind::UrlPrefix | TargetKind::Ip | TargetKind::Cidr) => {
            vec![Action::Http]
        }
    }
}

fn compile_target(class: AssetClass, raw: &str) -> Option<(TargetKind, String)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let (kind, canonical) = if let Some(suffix) = raw.strip_prefix("*.") {
        let suffix = crate::canonicalize_domain(suffix)?;
        (TargetKind::Wildcard, format!("*.{suffix}"))
    } else {
        let kind = match Target::parse(raw)? {
            Target::Domain(_) => TargetKind::Domain,
            Target::Url(_) => TargetKind::UrlPrefix,
            Target::Network(net) if net.prefix_len() == net.max_prefix_len() => TargetKind::Ip,
            Target::Network(_) => TargetKind::Cidr,
        };
        (kind, canonicalize_target(raw)?)
    };
    let fits = match class {
        AssetClass::Web | AssetClass::Other => true,
        AssetClass::Ip => kind == TargetKind::Ip,
        AssetClass::Cidr => matches!(kind, TargetKind::Ip | TargetKind::Cidr),
        AssetClass::NonWeb => false,
    };
    fits.then_some((kind, canonical))
}

/// Readable, collision-resistant rule ID: sanitization alone could merge distinct source IDs.
fn rule_id(platform: PlatformKind, source_id: &str) -> String {
    let prefix = match platform {
        PlatformKind::HackerOne => "h1",
        PlatformKind::Bugcrowd => "bc",
        PlatformKind::Intigriti => "itg",
    };
    let readable: String = source_id
        .chars()
        .take(40)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let digest = blake3::hash(source_id.as_bytes()).to_hex();
    format!("{prefix}-{readable}-{}", &digest.as_str()[..16])
}

pub fn valid_external_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn provenance_part(raw: &str) -> String {
    raw.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// HackerOne Hacker API: GET /v1/hackers/programs/{handle}/structured_scopes

#[derive(Deserialize)]
struct H1Page {
    data: Vec<H1Scope>,
    #[serde(default)]
    links: Option<H1Links>,
}

#[derive(Deserialize)]
struct H1Links {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
struct H1Scope {
    id: String,
    attributes: H1Attributes,
}

#[derive(Deserialize)]
struct H1Attributes {
    asset_type: String,
    asset_identifier: String,
    eligible_for_submission: bool,
}

fn parse_hackerone(raw: &[u8]) -> Result<Vec<Item>, PlatformImportError> {
    let page: H1Page =
        serde_json::from_slice(raw).map_err(|_| PlatformImportError::InvalidPayload)?;
    if page
        .links
        .and_then(|links| links.next)
        .is_some_and(|next| !next.is_empty())
    {
        return Err(PlatformImportError::IncompletePagination);
    }
    Ok(page
        .data
        .into_iter()
        .map(|scope| {
            let class = match scope.attributes.asset_type.to_ascii_uppercase().as_str() {
                "URL" | "WILDCARD" | "DOMAIN" => AssetClass::Web,
                "IP_ADDRESS" => AssetClass::Ip,
                "CIDR" => AssetClass::Cidr,
                "APPLE_STORE_APP_ID"
                | "GOOGLE_PLAY_APP_ID"
                | "OTHER_APK"
                | "OTHER_IPA"
                | "TESTFLIGHT"
                | "WINDOWS_APP_STORE_APP_ID"
                | "DOWNLOADABLE_EXECUTABLES"
                | "SOURCE_CODE"
                | "HARDWARE"
                | "SMART_CONTRACT" => AssetClass::NonWeb,
                _ => AssetClass::Other,
            };
            Item {
                provenance: format!("hackerone:structured_scope:{}", provenance_part(&scope.id)),
                source_id: scope.id,
                placement: if scope.attributes.eligible_for_submission {
                    Placement::InScope
                } else {
                    Placement::OutOfScope
                },
                class,
                target: scope.attributes.asset_identifier,
            }
        })
        .collect())
}

// Intigriti researcher API: GET /external/researcher/v1/programs/{id}/domains/{versionId}

#[derive(Deserialize)]
struct IntigritiDomainsResponse {
    domains: IntigritiDomainVersion,
}

#[derive(Deserialize)]
struct IntigritiDomainVersion {
    id: String,
    content: Vec<IntigritiDomain>,
}

#[derive(Deserialize)]
struct IntigritiDomain {
    id: String,
    #[serde(rename = "type")]
    asset_type: Option<IntigritiEnum>,
    endpoint: String,
    tier: Option<IntigritiEnum>,
}

#[derive(Deserialize)]
struct IntigritiEnum {
    value: Option<String>,
}

fn parse_intigriti(raw: &[u8]) -> Result<Vec<Item>, PlatformImportError> {
    let response: IntigritiDomainsResponse =
        serde_json::from_slice(raw).map_err(|_| PlatformImportError::InvalidPayload)?;
    let version = provenance_part(&response.domains.id);
    Ok(response
        .domains
        .content
        .into_iter()
        .map(|domain| {
            let tier = domain
                .tier
                .and_then(|tier| tier.value)
                .map(|value| value.trim().to_ascii_lowercase());
            let placement = match tier.as_deref() {
                Some(value) if value.contains("out of scope") => Placement::OutOfScope,
                Some("tier 1" | "tier 2" | "tier 3" | "tier 4" | "tier 5" | "no bounty") => {
                    Placement::InScope
                }
                _ => Placement::Unknown,
            };
            let kind = domain
                .asset_type
                .and_then(|kind| kind.value)
                .map(|value| value.trim().to_ascii_lowercase());
            let class = match kind.as_deref() {
                Some("url" | "wildcard" | "api") => AssetClass::Web,
                Some("iprange") => AssetClass::Cidr,
                Some("android" | "ios" | "mobile" | "device" | "hardware" | "desktop") => {
                    AssetClass::NonWeb
                }
                _ => AssetClass::Other,
            };
            Item {
                provenance: format!(
                    "intigriti:domains:{version}:{}",
                    provenance_part(&domain.id)
                ),
                source_id: domain.id,
                placement,
                class,
                target: domain.endpoint,
            }
        })
        .collect())
}

// Bugcrowd Hacker API: GET /v1/engagements/{id}/scope. The response format is not published,
// so this provisional format is strict and any divergence refuses the payload.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BugcrowdScopeResponse {
    data: BugcrowdScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BugcrowdScope {
    engagement_id: String,
    target_groups: Vec<BugcrowdGroup>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BugcrowdGroup {
    id: String,
    in_scope: bool,
    targets: Vec<BugcrowdTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BugcrowdTarget {
    id: String,
    name: String,
    uri: Option<String>,
    category: String,
}

fn parse_bugcrowd(raw: &[u8], expected: &str) -> Result<Vec<Item>, PlatformImportError> {
    let response: BugcrowdScopeResponse =
        serde_json::from_slice(raw).map_err(|_| PlatformImportError::InvalidPayload)?;
    if response.data.engagement_id != expected {
        return Err(PlatformImportError::ProgramMismatch);
    }
    let engagement = provenance_part(&response.data.engagement_id);
    let mut items = Vec::new();
    for group in response.data.target_groups {
        let group_id = provenance_part(&group.id);
        for target in group.targets {
            let class = match target.category.trim().to_ascii_lowercase().as_str() {
                "website" | "api" => AssetClass::Web,
                "network" => AssetClass::Cidr,
                "ios" | "android" | "hardware" | "iot" => AssetClass::NonWeb,
                _ => AssetClass::Other,
            };
            let identifier = target
                .uri
                .filter(|uri| !uri.trim().is_empty())
                .unwrap_or(target.name);
            items.push(Item {
                provenance: format!(
                    "bugcrowd:engagement:{engagement}:group:{group_id}:target:{}",
                    provenance_part(&target.id)
                ),
                source_id: format!("{}/{}", group.id, target.id),
                placement: if group.in_scope {
                    Placement::InScope
                } else {
                    Placement::OutOfScope
                },
                class,
                target: identifier,
            });
        }
    }
    Ok(items)
}
