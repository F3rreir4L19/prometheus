//! Event relay for the control plane (ADR 0016). Local senders leave signed events here over
//! loopback and the control plane on the phone collects them with a signed request. Everything
//! stays in memory: a restart drops what was not collected yet.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Json, Router};
use control_protocol::{
    ControlEvent, EventBatch, SignedEnvelope, MAX_QUEUED_AGE_SECONDS, MAX_QUEUED_EVENTS,
};
use storage::unix_time_seconds;

use crate::control::ControlIdentity;

/// Requests and submissions issued further than this from the local clock are refused.
const MAX_SKEW_SECONDS: u64 = 120;

pub struct EventRelay {
    identity: ControlIdentity,
    state: Mutex<RelayState>,
}

#[derive(Default)]
struct RelayState {
    /// Only the latest heartbeat matters, so it never competes for queue space.
    heartbeat: Option<SignedEnvelope>,
    last_heartbeat: Option<(u64, u64)>,
    queue: VecDeque<SignedEnvelope>,
    last_request: Option<(u64, u64)>,
}

impl EventRelay {
    pub fn new(identity: ControlIdentity) -> Self {
        Self {
            identity,
            state: Mutex::default(),
        }
    }

    fn authentic(&self, envelope: &SignedEnvelope, now: u64) -> Result<(), StatusCode> {
        if envelope.key_id != self.identity.key_id || envelope.verify(&self.identity.key).is_err() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if envelope.payload.issued_at().abs_diff(now) > MAX_SKEW_SECONDS {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }

    /// Queue an event signed by this worker.
    fn submit(&self, envelope: SignedEnvelope, now: u64) -> Result<(), StatusCode> {
        self.authentic(&envelope, now)?;
        let worker_id = match &envelope.payload {
            ControlEvent::Heartbeat(event) => Some(&event.worker_id),
            ControlEvent::PassiveRunSummary(event) => Some(&event.worker_id),
            ControlEvent::ReviewRequested(_) => None,
            ControlEvent::ReviewConfirmed(_) | ControlEvent::EventsRequested(_) => {
                return Err(StatusCode::FORBIDDEN)
            }
        };
        if worker_id.is_some_and(|id| *id != self.identity.worker_id) {
            return Err(StatusCode::FORBIDDEN);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if let Some(order) = heartbeat_order(&envelope) {
            if state.last_heartbeat.is_some_and(|last| order <= last) {
                return Err(StatusCode::CONFLICT);
            }
            state.last_heartbeat = Some(order);
            state.heartbeat = Some(envelope);
            return Ok(());
        }
        state.queue.retain(|queued| !outdated(queued, now));
        if state
            .queue
            .iter()
            .any(|queued| queued.signature == envelope.signature)
        {
            return Ok(());
        }
        if state.queue.len() >= MAX_QUEUED_EVENTS {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        state.queue.push_back(envelope);
        Ok(())
    }

    /// Drop what the control plane already handled and return the rest. Events stay queued until
    /// a later request confirms them, so a lost response loses nothing.
    fn collect(&self, envelope: SignedEnvelope, now: u64) -> Result<EventBatch, StatusCode> {
        self.authentic(&envelope, now)?;
        let ControlEvent::EventsRequested(request) = envelope.payload else {
            return Err(StatusCode::FORBIDDEN);
        };
        if request.worker_id != self.identity.worker_id {
            return Err(StatusCode::FORBIDDEN);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let order = (request.issued_at, request.sequence);
        if state.last_request.is_some_and(|last| order <= last) {
            return Err(StatusCode::CONFLICT);
        }
        state.last_request = Some(order);
        let handled = |event: &SignedEnvelope| request.delivered.contains(&event.signature);
        state
            .queue
            .retain(|event| !handled(event) && !outdated(event, now));
        state.heartbeat.take_if(|event| handled(event));
        Ok(EventBatch {
            events: state
                .heartbeat
                .iter()
                .chain(&state.queue)
                .cloned()
                .collect(),
        })
    }
}

fn heartbeat_order(envelope: &SignedEnvelope) -> Option<(u64, u64)> {
    match &envelope.payload {
        ControlEvent::Heartbeat(event) => Some((event.issued_at, event.sequence)),
        _ => None,
    }
}

fn outdated(envelope: &SignedEnvelope, now: u64) -> bool {
    let lifetime = match &envelope.payload {
        ControlEvent::ReviewRequested(event) => u64::from(event.ttl_seconds),
        _ => MAX_QUEUED_AGE_SECONDS,
    };
    now.saturating_sub(envelope.payload.issued_at()) >= lifetime.min(MAX_QUEUED_AGE_SECONDS)
}

fn decode(body: &[u8]) -> Result<(SignedEnvelope, u64), StatusCode> {
    let envelope = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let now = unix_time_seconds().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok((envelope, now))
}

async fn submit_route(
    State(relay): State<Arc<EventRelay>>,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    let (envelope, now) = decode(&body)?;
    relay.submit(envelope, now)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn collect_route(
    State(relay): State<Arc<EventRelay>>,
    body: Bytes,
) -> Result<Json<EventBatch>, StatusCode> {
    let (envelope, now) = decode(&body)?;
    relay.collect(envelope, now).map(Json)
}

pub fn router(relay: EventRelay) -> Router {
    Router::new()
        .route("/v1/worker-events", post(submit_route))
        .route("/v1/worker-events/collect", post(collect_route))
        .with_state(Arc::new(relay))
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
