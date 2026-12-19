//! Collects signed events from the worker's relay (ADR 0016). The phone cannot publish an HTTPS
//! endpoint on the tailnet, so it asks for events instead of receiving them.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use control_protocol::{EventBatch, SignedEnvelope, MAX_QUEUED_EVENTS};
use thiserror::Error;
use url::Url;

use crate::{review::worker_endpoint, ControlPlane};

const MAX_BATCH_BYTES: usize = 256 * 1024;
/// The queue plus the latest heartbeat.
const MAX_BATCH_EVENTS: usize = MAX_QUEUED_EVENTS + 1;

#[derive(Debug, Error)]
pub enum CollectSettingsError {
    #[error("worker events URL must be HTTPS or numeric loopback HTTP")]
    WorkerUrl,
    #[error("could not build the worker events client")]
    Client,
}

#[derive(Debug, Error)]
pub(crate) enum CollectError {
    #[error("the clock is outside the supported Unix range")]
    Clock,
    #[error("could not sign the request")]
    Signing,
    #[error("the worker could not be reached")]
    Transport,
    #[error("the worker refused the request ({0})")]
    Refused(u16),
    #[error("the worker sent an invalid batch")]
    Batch,
}

pub struct WorkerEventCollector {
    client: reqwest::Client,
    endpoint: Url,
    plane: ControlPlane,
    /// Events already handled, reported until a request gets through.
    delivered: Vec<String>,
}

impl WorkerEventCollector {
    pub fn new(origin: &str, plane: ControlPlane) -> Result<Self, CollectSettingsError> {
        let endpoint = worker_endpoint(origin, "/v1/worker-events/collect")
            .ok_or(CollectSettingsError::WorkerUrl)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| CollectSettingsError::Client)?;
        Ok(Self {
            client,
            endpoint,
            plane,
            delivered: Vec::new(),
        })
    }

    pub async fn run(mut self, every: Duration) {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut failing = false;
        loop {
            interval.tick().await;
            match self.collect().await {
                Ok(()) if failing => {
                    eprintln!("worker events collected again");
                    failing = false;
                }
                Ok(()) => {}
                // Only the first failure in a row is logged; the watchdog reports the outage.
                Err(error) if !failing => {
                    eprintln!("worker events not collected: {error}");
                    failing = true;
                }
                Err(_) => {}
            }
        }
    }

    pub(crate) async fn collect(&mut self) -> Result<(), CollectError> {
        let clock = unix_clock()?;
        let request = self
            .plane
            .events_request(
                clock.as_secs(),
                u64::try_from(clock.as_micros()).map_err(|_| CollectError::Clock)?,
                self.delivered.clone(),
            )
            .map_err(|_| CollectError::Signing)?;
        let response = self
            .client
            .post(self.endpoint.clone())
            .json(&request)
            .send()
            .await
            .map_err(|_| CollectError::Transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(CollectError::Refused(response.status().as_u16()));
        }
        let batch = read_batch(response).await?;
        // The worker dropped these before answering.
        self.delivered.clear();
        let now = unix_clock()?.as_secs();
        for envelope in batch.events {
            self.receive(envelope, now);
        }
        Ok(())
    }

    fn receive(&mut self, envelope: SignedEnvelope, now: u64) {
        // The worker's clock is slightly ahead: the event is still queued on the next request.
        if envelope.payload.issued_at() > now {
            return;
        }
        let signature = envelope.signature.clone();
        match self.plane.receive_collected(envelope, now) {
            StatusCode::NO_CONTENT => self.delivered.push(signature),
            // No room right now: leave it queued on the worker.
            StatusCode::SERVICE_UNAVAILABLE => {}
            status => {
                eprintln!("worker event refused ({})", status.as_u16());
                self.delivered.push(signature);
            }
        }
    }
}

async fn read_batch(mut response: reqwest::Response) -> Result<EventBatch, CollectError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| CollectError::Transport)?
    {
        if body.len() + chunk.len() > MAX_BATCH_BYTES {
            return Err(CollectError::Batch);
        }
        body.extend_from_slice(&chunk);
    }
    let batch: EventBatch = serde_json::from_slice(&body).map_err(|_| CollectError::Batch)?;
    if batch.events.len() > MAX_BATCH_EVENTS
        || batch.events.iter().any(|event| event.signature.len() != 64)
    {
        return Err(CollectError::Batch);
    }
    Ok(batch)
}

fn unix_clock() -> Result<Duration, CollectError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CollectError::Clock)
}

#[cfg(test)]
#[path = "collect_tests.rs"]
mod tests;
