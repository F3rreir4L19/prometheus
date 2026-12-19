use std::sync::{Arc, Mutex};

use anyhow::{ensure, Context, Result};
use axum::{extract::State, routing::post, Json, Router};
use control_protocol::{
    ApprovalPayload, ControlEvent, PassiveRunSummary, WorkerHeartbeat, MIN_KEY_BYTES,
};
use domain::{ApprovalId, CollectionCompleteness, DeltaCounts, ScopeSnapshotId, ToolRunId};

use super::*;
use crate::{NoticeReceivers, ReviewDesk, ReviewPrompt};

const KEY: [u8; MIN_KEY_BYTES] = [52; MIN_KEY_BYTES];

/// A worker that always answers with `batch` and keeps what it was asked.
#[derive(Clone, Default)]
struct Worker {
    batch: Arc<Mutex<Vec<SignedEnvelope>>>,
    requests: Arc<Mutex<Vec<SignedEnvelope>>>,
    down: Arc<Mutex<bool>>,
}

impl Worker {
    async fn serve(&self) -> Result<String> {
        let router = Router::new()
            .route(
                "/v1/worker-events/collect",
                post(
                    |State(worker): State<Self>, Json(request): Json<SignedEnvelope>| async move {
                        if let Ok(mut requests) = worker.requests.lock() {
                            requests.push(request);
                        }
                        if worker.down.lock().is_ok_and(|down| *down) {
                            return Err(StatusCode::SERVICE_UNAVAILABLE);
                        }
                        let events = worker.batch.lock().map(|b| b.clone()).unwrap_or_default();
                        Ok(Json(EventBatch { events }))
                    },
                ),
            )
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, router).await });
        Ok(origin)
    }

    fn answer(&self, events: Vec<SignedEnvelope>) {
        if let Ok(mut batch) = self.batch.lock() {
            *batch = events;
        }
    }

    fn set_down(&self, value: bool) {
        if let Ok(mut down) = self.down.lock() {
            *down = value;
        }
    }

    fn last_delivered(&self) -> Result<Vec<String>> {
        let requests = self.requests.lock().ok().context("requests")?;
        let request = requests.last().context("one request")?;
        request.verify(&KEY)?;
        let ControlEvent::EventsRequested(request) = &request.payload else {
            anyhow::bail!("not an events request");
        };
        ensure!(request.worker_id == "worker", "wrong worker");
        Ok(request.delivered.clone())
    }
}

fn sign(event: ControlEvent) -> Result<SignedEnvelope> {
    Ok(SignedEnvelope::sign("key".into(), event, &KEY)?)
}

fn heartbeat(issued_at: u64) -> Result<SignedEnvelope> {
    sign(ControlEvent::Heartbeat(WorkerHeartbeat {
        worker_id: "worker".into(),
        issued_at,
        sequence: issued_at,
    }))
}

fn summary(issued_at: u64) -> Result<SignedEnvelope> {
    sign(ControlEvent::PassiveRunSummary(PassiveRunSummary {
        worker_id: "worker".into(),
        issued_at,
        sequence: 1,
        run_id: ToolRunId("run-1".into()),
        scope_snapshot_id: ScopeSnapshotId("lab-1".into()),
        completeness: CollectionCompleteness::Complete,
        deltas: DeltaCounts::default(),
    }))
}

fn review(issued_at: u64) -> Result<SignedEnvelope> {
    sign(ControlEvent::ReviewRequested(ApprovalPayload {
        approval_id: ApprovalId("ap-1".into()),
        scope_snapshot_id: ScopeSnapshotId("lab-1".into()),
        nonce: "1".repeat(64),
        operation_hash: "a".repeat(64),
        issued_at,
        ttl_seconds: 600,
    }))
}

struct Fixture {
    worker: Worker,
    collector: WorkerEventCollector,
    notices: NoticeReceivers,
    prompts: tokio::sync::mpsc::Receiver<ReviewPrompt>,
    now: u64,
}

/// A control plane with a 45 s heartbeat TTL that started `uptime` seconds ago.
async fn fixture(uptime: u64) -> Result<Fixture> {
    let now = unix_clock()?.as_secs();
    let (desk, prompts) = ReviewDesk::new(
        "review-key".into(),
        vec![7; MIN_KEY_BYTES],
        vec![("analyst-1".into(), 555, -1001)],
    )?;
    let (plane, notices) = ControlPlane::started_at(
        "worker",
        "key",
        &KEY,
        45,
        now - uptime,
        Some(Arc::new(desk)),
    )?;
    let worker = Worker::default();
    let collector = WorkerEventCollector::new(&worker.serve().await?, plane)?;
    Ok(Fixture {
        worker,
        collector,
        notices,
        prompts,
        now,
    })
}

#[tokio::test]
async fn handled_events_are_confirmed_until_a_request_gets_through() -> Result<()> {
    let mut f = fixture(1_000).await?;
    // The summary and the review waited longer than the heartbeat TTL while the phone was away.
    let events = vec![
        heartbeat(f.now - 5)?,
        summary(f.now - 300)?,
        review(f.now - 300)?,
    ];
    let signatures: Vec<String> = events.iter().map(|e| e.signature.clone()).collect();
    f.worker.answer(events);
    f.collector.collect().await?;
    assert!(f.worker.last_delivered()?.is_empty());
    assert!(f.notices.summaries.try_recv().is_ok());
    assert!(f.prompts.try_recv().is_ok());

    // The confirmation is lost with the failed request and repeated on the next one.
    f.worker.answer(Vec::new());
    f.worker.set_down(true);
    assert!(matches!(
        f.collector.collect().await,
        Err(CollectError::Refused(503))
    ));
    f.worker.set_down(false);
    f.collector.collect().await?;
    assert_eq!(f.worker.last_delivered()?, signatures);
    f.collector.collect().await?;
    assert!(f.worker.last_delivered()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn stale_forged_and_early_events_have_no_effect() -> Result<()> {
    let mut f = fixture(100).await?;
    let stale_heartbeat = heartbeat(f.now - 45)?;
    let before_start = review(f.now - 100)?;
    let mut forged = summary(f.now - 1)?;
    forged.signature = "0".repeat(64);
    let early = review(f.now + 60)?;
    f.worker.answer(vec![
        stale_heartbeat.clone(),
        before_start.clone(),
        forged.clone(),
        early,
    ]);
    f.collector.collect().await?;
    assert!(f.notices.summaries.try_recv().is_err());
    assert!(f.prompts.try_recv().is_err());
    // Refused events are dropped. One from a clock that runs ahead waits for its time.
    f.collector.collect().await?;
    assert_eq!(
        f.worker.last_delivered()?,
        [stale_heartbeat, before_start, forged].map(|event| event.signature)
    );
    Ok(())
}

#[tokio::test]
async fn oversized_batches_and_unsafe_origins_are_refused() -> Result<()> {
    let mut f = fixture(100).await?;
    f.worker
        .answer(vec![heartbeat(f.now - 1)?; MAX_BATCH_EVENTS + 1]);
    assert!(matches!(
        f.collector.collect().await,
        Err(CollectError::Batch)
    ));
    for origin in [
        "http://worker.example.test",
        "https://user:sample@worker.example.test",
        "https://worker.example.test/?sample=1",
    ] {
        assert!(WorkerEventCollector::new(origin, f.collector.plane.clone()).is_err());
    }
    assert!(
        WorkerEventCollector::new("https://worker.example.test:8443", f.collector.plane).is_ok()
    );
    Ok(())
}
