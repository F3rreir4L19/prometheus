//! Review desk (ADR 0009, M5b). Holds announced approvals in memory, asks the reviewer through an
//! opaque Telegram button and turns a valid click into a signed confirmation for the worker.
//! The nonce never leaves this process except inside the signed envelope to the worker.

use std::{collections::HashMap, sync::Mutex, time::Duration};

use control_protocol::{
    valid_identifier, ApprovalPayload, ControlEvent, ReviewConfirmation, SignedEnvelope,
    MIN_KEY_BYTES,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::mpsc;
use url::{Host, Url};

pub const MAX_PENDING_REVIEWS: usize = 64;
const PROMPT_CAPACITY: usize = 16;
const MAX_REVIEW_TTL_SECONDS: u32 = 3_600;
pub const CALLBACK_PREFIX: &str = "approve:";

#[derive(Debug, Error)]
pub enum ReviewSettingsError {
    #[error("invalid review key ID or key")]
    Key,
    #[error("reviewers must be `id:telegram_user_id:chat_id` entries separated by commas")]
    Reviewers,
    #[error("worker review URL must be HTTPS or numeric loopback HTTP")]
    WorkerUrl,
    #[error("could not build the worker review client")]
    Client,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterError {
    Invalid,
    Expired,
    Duplicate,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallbackError {
    Unknown,
    Expired,
    NotReviewer,
    WrongChat,
    Signing,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Reviewer {
    id: String,
    telegram_user_id: i64,
    chat_id: i64,
}

/// What Telegram shows. It carries no nonce and no scope data beyond short identifiers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewPrompt {
    pub callback_data: String,
    pub approval_id: String,
    pub operation_hash: String,
    pub expires_at: u64,
}

impl ReviewPrompt {
    pub fn render(&self, now: u64) -> String {
        let short = |text: &str| text.chars().take(12).collect::<String>();
        format!(
            "Prometheus: revisão pendente\nAprovação {}\nOperação {}\nExpira em {} min",
            short(&self.approval_id),
            short(&self.operation_hash),
            self.expires_at.saturating_sub(now).div_ceil(60)
        )
    }
}

struct Pending {
    payload: ApprovalPayload,
    expires_at: u64,
}

pub struct ReviewDesk {
    key_id: String,
    key: Vec<u8>,
    reviewers: Vec<Reviewer>,
    pending: Mutex<HashMap<String, Pending>>,
    prompts: mpsc::Sender<ReviewPrompt>,
}

fn hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `analyst-1:123456789:-100123,analyst-2:...`
pub fn parse_reviewers(text: &str) -> Result<Vec<(String, i64, i64)>, ReviewSettingsError> {
    text.split(',')
        .map(|entry| {
            let mut parts = entry.trim().split(':');
            let (Some(id), Some(user), Some(chat), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(ReviewSettingsError::Reviewers);
            };
            let user = user.parse().map_err(|_| ReviewSettingsError::Reviewers)?;
            let chat = chat.parse().map_err(|_| ReviewSettingsError::Reviewers)?;
            if !valid_identifier(id) || user == 0 || chat == 0 {
                return Err(ReviewSettingsError::Reviewers);
            }
            Ok((id.to_owned(), user, chat))
        })
        .collect()
}

impl ReviewDesk {
    pub fn new(
        key_id: String,
        key: Vec<u8>,
        reviewers: Vec<(String, i64, i64)>,
    ) -> Result<(Self, mpsc::Receiver<ReviewPrompt>), ReviewSettingsError> {
        if !valid_identifier(&key_id) || key.len() < MIN_KEY_BYTES {
            return Err(ReviewSettingsError::Key);
        }
        if reviewers.is_empty() {
            return Err(ReviewSettingsError::Reviewers);
        }
        let (prompts, receiver) = mpsc::channel(PROMPT_CAPACITY);
        Ok((
            Self {
                key_id,
                key,
                reviewers: reviewers
                    .into_iter()
                    .map(|(id, telegram_user_id, chat_id)| Reviewer {
                        id,
                        telegram_user_id,
                        chat_id,
                    })
                    .collect(),
                pending: Mutex::new(HashMap::new()),
                prompts,
            },
            receiver,
        ))
    }

    /// Unguessable without the review key, stable per approval, and free of the nonce.
    fn opaque(&self, payload: &ApprovalPayload) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"prometheus-review-callback\0");
        hasher.update(&self.key);
        hasher.update(payload.approval_id.0.as_bytes());
        hasher.update(b"\0");
        hasher.update(payload.nonce.as_bytes());
        hasher
            .finalize()
            .iter()
            .take(16)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Keep an approval announced by the worker and ask for it on Telegram.
    pub fn register(&self, payload: ApprovalPayload, now: u64) -> Result<(), RegisterError> {
        if !valid_identifier(&payload.approval_id.0)
            || !valid_identifier(&payload.scope_snapshot_id.0)
            || !hex64(&payload.nonce)
            || !hex64(&payload.operation_hash)
            || payload.ttl_seconds == 0
            || payload.ttl_seconds > MAX_REVIEW_TTL_SECONDS
        {
            return Err(RegisterError::Invalid);
        }
        let expires_at = payload.issued_at + u64::from(payload.ttl_seconds);
        if now < payload.issued_at || now >= expires_at {
            return Err(RegisterError::Expired);
        }
        let opaque = self.opaque(&payload);
        let prompt = ReviewPrompt {
            callback_data: format!("{CALLBACK_PREFIX}{opaque}"),
            approval_id: payload.approval_id.0.clone(),
            operation_hash: payload.operation_hash.clone(),
            expires_at,
        };
        let Ok(mut pending) = self.pending.lock() else {
            return Err(RegisterError::Full);
        };
        pending.retain(|_, entry| entry.expires_at > now);
        if pending.contains_key(&opaque) {
            return Err(RegisterError::Duplicate);
        }
        if pending.len() >= MAX_PENDING_REVIEWS {
            return Err(RegisterError::Full);
        }
        if self.prompts.try_send(prompt).is_err() {
            return Err(RegisterError::Full);
        }
        pending.insert(
            opaque,
            Pending {
                payload,
                expires_at,
            },
        );
        Ok(())
    }

    /// Turn a button press into a signed confirmation. The worker repeats every check.
    pub fn confirm(
        &self,
        callback_data: &str,
        telegram_user_id: i64,
        chat_id: i64,
        now: u64,
    ) -> Result<SignedEnvelope, CallbackError> {
        let opaque = callback_data
            .strip_prefix(CALLBACK_PREFIX)
            .ok_or(CallbackError::Unknown)?;
        let reviewer = self
            .reviewers
            .iter()
            .find(|reviewer| reviewer.telegram_user_id == telegram_user_id)
            .ok_or(CallbackError::NotReviewer)?;
        if reviewer.chat_id != chat_id {
            return Err(CallbackError::WrongChat);
        }
        let mut pending = self.pending.lock().map_err(|_| CallbackError::Unknown)?;
        let entry = pending.get(opaque).ok_or(CallbackError::Unknown)?;
        if now >= entry.expires_at {
            pending.remove(opaque);
            return Err(CallbackError::Expired);
        }
        let payload = &entry.payload;
        SignedEnvelope::sign(
            self.key_id.clone(),
            ControlEvent::ReviewConfirmed(ReviewConfirmation {
                approval_id: payload.approval_id.clone(),
                scope_snapshot_id: payload.scope_snapshot_id.clone(),
                nonce: payload.nonce.clone(),
                operation_hash: payload.operation_hash.clone(),
                reviewer_id: reviewer.id.clone(),
                chat_id,
                issued_at: now,
            }),
            &self.key,
        )
        .map_err(|_| CallbackError::Signing)
    }

    /// Whether the approval behind a prompt can still be pressed.
    pub fn is_pending(&self, callback_data: &str, now: u64) -> bool {
        callback_data
            .strip_prefix(CALLBACK_PREFIX)
            .zip(self.pending.lock().ok())
            .is_some_and(|(opaque, pending)| {
                pending
                    .get(opaque)
                    .is_some_and(|entry| now < entry.expires_at)
            })
    }

    /// Forget an approval once the worker gave a final answer for it.
    pub fn settle(&self, callback_data: &str) {
        if let (Some(opaque), Ok(mut pending)) = (
            callback_data.strip_prefix(CALLBACK_PREFIX),
            self.pending.lock(),
        ) {
            pending.remove(opaque);
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().map_or(0, |pending| pending.len())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Delivery {
    Consumed,
    /// The worker refused this attempt. Whether the approval is still usable depends on the reason.
    Refused(String),
    /// Transport or worker failure; the approval stays pending for another try.
    Unavailable,
}

/// Refusals after which no reviewer can ever consume the approval through this desk. The worker
/// keeps an approval pending after identity, chat or clock refusals, so those must not settle it:
/// another, authorized reviewer can still press the same button.
const TERMINAL_REFUSALS: [&str; 6] = [
    "unknown_approval",
    "not_pending",
    "expired",
    "stale_snapshot",
    "nonce_mismatch",
    "operation_mismatch",
];

impl Delivery {
    /// True when the desk should forget the approval.
    pub fn is_final(&self) -> bool {
        match self {
            Self::Consumed => true,
            Self::Refused(reason) => TERMINAL_REFUSALS.contains(&reason.as_str()),
            Self::Unavailable => false,
        }
    }
}

/// A route on the worker's origin, which must be HTTPS or numeric loopback HTTP.
pub(crate) fn worker_endpoint(origin: &str, path: &str) -> Option<Url> {
    let mut endpoint = Url::parse(origin).ok()?;
    let loopback = match endpoint.host() {
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        _ => false,
    };
    if !(endpoint.scheme() == "https" || (endpoint.scheme() == "http" && loopback))
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return None;
    }
    endpoint.set_path(path);
    Some(endpoint)
}

/// Client for the worker's loopback review API, published through the restricted proxy.
pub struct WorkerReviewClient {
    client: reqwest::Client,
    endpoint: Url,
}

impl WorkerReviewClient {
    pub fn new(origin: &str) -> Result<Self, ReviewSettingsError> {
        let endpoint =
            worker_endpoint(origin, "/v1/review/confirm").ok_or(ReviewSettingsError::WorkerUrl)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| ReviewSettingsError::Client)?;
        Ok(Self { client, endpoint })
    }

    pub async fn deliver(&self, envelope: &SignedEnvelope) -> Delivery {
        let Ok(body) = serde_json::to_vec(envelope) else {
            return Delivery::Unavailable;
        };
        let Ok(response) = self
            .client
            .post(self.endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
        else {
            return Delivery::Unavailable;
        };
        let status = response.status();
        let reason = response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|value| value["error"].as_str().map(str::to_owned))
            .filter(|reason| {
                reason.len() <= 32 && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            .unwrap_or_else(|| "refused".to_owned());
        match status.as_u16() {
            200 => Delivery::Consumed,
            409 => Delivery::Refused(reason),
            _ => Delivery::Unavailable,
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
