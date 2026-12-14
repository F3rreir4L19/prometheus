//! Offline deterministic authorization over an explicitly selected immutable snapshot.

pub mod platform;
mod target;

use std::collections::HashSet;

use domain::{Action, Decision, Effect, ScopeSnapshot, ScopeSnapshotId, ScopeSource, TargetKind};
use serde::{Deserialize, Serialize};
use target::{Matcher, Target};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("invalid scope document")]
    InvalidDocument,
    #[error("unsupported scope document version")]
    UnsupportedVersion,
    #[error("invalid snapshot metadata or source")]
    InvalidSnapshot,
    #[error("invalid rule at index {0}")]
    InvalidRule(usize),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    snapshot: ScopeSnapshot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    RuleAllow,
    RuleDeny,
    NoMatchingRule,
    MalformedTarget,
    InactiveSnapshot,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Verdict<'a> {
    pub decision: Decision,
    pub reason: Reason,
    pub rule_id: Option<&'a str>,
}

impl Verdict<'_> {
    pub fn is_allowed(&self) -> bool {
        self.decision == Decision::Allow
    }

    pub fn malformed() -> Self {
        Self::new(Decision::Unknown, Reason::MalformedTarget, None)
    }

    fn new(decision: Decision, reason: Reason, rule_id: Option<&str>) -> Verdict<'_> {
        Verdict {
            decision,
            reason,
            rule_id,
        }
    }
}

#[derive(Debug)]
pub struct ScopeEngine {
    snapshot: ScopeSnapshot,
    source_hash: blake3::Hash,
    matchers: Vec<Matcher>,
}

impl ScopeEngine {
    /// Import the versioned reviewed document. JSON is accepted as a subset of YAML.
    pub fn from_yaml(input: &[u8]) -> Result<Self, ScopeError> {
        let document: Document =
            serde_yaml::from_slice(input).map_err(|_| ScopeError::InvalidDocument)?;
        if document.version != 1 {
            return Err(ScopeError::UnsupportedVersion);
        }
        if !valid_provenance(&document.snapshot) {
            return Err(ScopeError::InvalidSnapshot);
        }
        Self::compile(document.snapshot, blake3::hash(input))
    }

    fn compile(snapshot: ScopeSnapshot, source_hash: blake3::Hash) -> Result<Self, ScopeError> {
        if !valid_id(&snapshot.id.0)
            || !valid_id(&snapshot.program_id.0)
            || snapshot.valid_from >= snapshot.expires_at
            || snapshot
                .supersedes_id
                .as_ref()
                .is_some_and(|previous| previous == &snapshot.id || !valid_id(&previous.0))
        {
            return Err(ScopeError::InvalidSnapshot);
        }

        let mut ids = HashSet::new();
        let mut matchers = Vec::with_capacity(snapshot.rules.len());
        for (index, rule) in snapshot.rules.iter().enumerate() {
            if !valid_id(&rule.id.0)
                || !ids.insert(&rule.id)
                || rule.actions.is_empty()
                || rule
                    .provenance
                    .as_deref()
                    .is_some_and(|p| !valid_label(p, 256))
            {
                return Err(ScopeError::InvalidRule(index));
            }
            let matcher =
                Matcher::compile(rule.kind, &rule.target).ok_or(ScopeError::InvalidRule(index))?;
            matchers.push(matcher);
        }
        Ok(Self {
            snapshot,
            source_hash,
            matchers,
        })
    }

    pub fn snapshot_id(&self) -> &ScopeSnapshotId {
        &self.snapshot.id
    }

    pub fn snapshot(&self) -> &ScopeSnapshot {
        &self.snapshot
    }

    pub fn source_hash(&self) -> blake3::Hash {
        self.source_hash
    }

    /// Only an explicit passive domain rule can authorize sending a seed to a provider.
    pub fn is_passive_collection_seed(
        &self,
        snapshot: &ScopeSnapshotId,
        now: u64,
        seed: &str,
    ) -> bool {
        seed.contains('.')
            && self.snapshot.passive_live.is_some()
            && self
                .evaluate(snapshot, now, Action::Passive, seed)
                .is_allowed()
            && self
                .snapshot
                .rules
                .iter()
                .zip(&self.matchers)
                .any(|(rule, matcher)| {
                    rule.effect == Effect::Allow
                        && rule.kind == TargetKind::Domain
                        && rule.actions.contains(&Action::Passive)
                        && matches!(matcher, Matcher::Domain(domain) if domain == seed)
                })
    }

    /// The caller supplies the job snapshot ID and loads this engine from the active revision.
    pub fn evaluate(
        &self,
        job_snapshot: &ScopeSnapshotId,
        now: u64,
        action: Action,
        raw: &str,
    ) -> Verdict<'_> {
        if job_snapshot != self.snapshot_id()
            || !(self.snapshot.valid_from..self.snapshot.expires_at).contains(&now)
        {
            return Verdict::new(Decision::Unknown, Reason::InactiveSnapshot, None);
        }
        let Some(target) = Target::parse(raw) else {
            return Verdict::malformed();
        };
        let mut allowed = None;
        for (rule, matcher) in self.snapshot.rules.iter().zip(&self.matchers) {
            if rule.actions.contains(&action)
                && matcher.matches(&target, rule.effect == Effect::Deny)
            {
                let id = Some(rule.id.0.as_str());
                match rule.effect {
                    Effect::Deny => return Verdict::new(Decision::Deny, Reason::RuleDeny, id),
                    Effect::Allow => allowed = allowed.or(id),
                }
            }
        }
        if allowed.is_some() {
            Verdict::new(Decision::Allow, Reason::RuleAllow, allowed)
        } else {
            Verdict::new(Decision::Unknown, Reason::NoMatchingRule, None)
        }
    }

    /// Validate an absolute URL independently at each hop. Relative locations require mediation.
    pub fn evaluate_redirect_hop(
        &self,
        job_snapshot: &ScopeSnapshotId,
        now: u64,
        action: Action,
        location: &str,
    ) -> Verdict<'_> {
        if matches!(Target::parse(location), Some(Target::Url(_))) {
            self.evaluate(job_snapshot, now, action, location)
        } else {
            Verdict::malformed()
        }
    }
}

pub fn canonicalize_target(input: &str) -> Option<String> {
    Target::parse(input).map(|target| target.canonical())
}

pub fn canonicalize_domain(input: &str) -> Option<String> {
    match Target::parse(input)? {
        Target::Domain(name) => Some(name),
        Target::Url(_) | Target::Network(_) => None,
    }
}

/// The identifier contract for snapshot and program IDs.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

/// Reviewed manual documents carry no platform block. Platform-native documents name the
/// platform, the payload digest and the provenance of every rule. Feeds and inferences never import.
fn valid_provenance(snapshot: &ScopeSnapshot) -> bool {
    match (snapshot.source, &snapshot.platform) {
        (ScopeSource::ManualReviewed, None) => true,
        (ScopeSource::PlatformNative, Some(platform)) => {
            valid_label(&platform.external_program_id, 128)
                && valid_label(&platform.origin, 256)
                && platform.payload_blake3.len() == 64
                && platform
                    .payload_blake3
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                && snapshot.rules.iter().all(|rule| rule.provenance.is_some())
        }
        _ => false,
    }
}

fn valid_label(label: &str, max: usize) -> bool {
    !label.is_empty()
        && label.len() <= max
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
