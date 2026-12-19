use anyhow::{anyhow, Result};
use control_protocol::{
    ApprovalPayload, EventsRequest, PassiveRunSummary, ReviewConfirmation, WorkerHeartbeat,
};
use domain::{ApprovalId, CollectionCompleteness, DeltaCounts, ScopeSnapshotId, ToolRunId};

use super::*;

const KEY: [u8; 32] = [51; 32];
const NOW: u64 = 10_000;

fn relay() -> EventRelay {
    EventRelay::new(ControlIdentity {
        worker_id: "worker".into(),
        key_id: "key".into(),
        key: KEY.to_vec(),
    })
}

fn sign(event: ControlEvent) -> Result<SignedEnvelope> {
    Ok(SignedEnvelope::sign("key".into(), event, &KEY)?)
}

fn heartbeat(issued_at: u64, sequence: u64) -> Result<SignedEnvelope> {
    sign(ControlEvent::Heartbeat(WorkerHeartbeat {
        worker_id: "worker".into(),
        issued_at,
        sequence,
    }))
}

fn summary(worker_id: &str, run: usize) -> Result<SignedEnvelope> {
    sign(ControlEvent::PassiveRunSummary(PassiveRunSummary {
        worker_id: worker_id.into(),
        issued_at: NOW,
        sequence: 1,
        run_id: ToolRunId(format!("run-{run}")),
        scope_snapshot_id: ScopeSnapshotId("lab-1".into()),
        completeness: CollectionCompleteness::Complete,
        deltas: DeltaCounts::default(),
    }))
}

fn review(ttl_seconds: u32) -> Result<SignedEnvelope> {
    sign(ControlEvent::ReviewRequested(ApprovalPayload {
        approval_id: ApprovalId("ap-1".into()),
        scope_snapshot_id: ScopeSnapshotId("lab-1".into()),
        nonce: "1".repeat(64),
        operation_hash: "a".repeat(64),
        issued_at: NOW,
        ttl_seconds,
    }))
}

fn request(issued_at: u64, sequence: u64, delivered: &[&SignedEnvelope]) -> Result<SignedEnvelope> {
    sign(ControlEvent::EventsRequested(EventsRequest {
        worker_id: "worker".into(),
        issued_at,
        sequence,
        delivered: delivered
            .iter()
            .map(|event| event.signature.clone())
            .collect(),
    }))
}

fn collected(relay: &EventRelay, request: SignedEnvelope, now: u64) -> Result<Vec<String>> {
    let batch = relay
        .collect(request, now)
        .map_err(|status| anyhow!("refused with {status}"))?;
    Ok(batch.events.into_iter().map(|e| e.signature).collect())
}

#[test]
fn events_stay_queued_until_a_later_request_confirms_them() -> Result<()> {
    let relay = relay();
    let (old, beat, run) = (
        heartbeat(NOW, 1)?,
        heartbeat(NOW, 2)?,
        summary("worker", 1)?,
    );
    for event in [&old, &beat, &run, &run] {
        assert_eq!(relay.submit(event.clone(), NOW), Ok(()));
    }
    // The latest heartbeat replaced the older one, and the repeated summary is queued once.
    let both = [beat.signature.clone(), run.signature.clone()];
    assert_eq!(collected(&relay, request(NOW, 1, &[])?, NOW)?, both);
    // The response was lost: the same events come back.
    assert_eq!(collected(&relay, request(NOW, 2, &[])?, NOW)?, both);
    assert_eq!(
        collected(&relay, request(NOW, 3, &[&beat, &run])?, NOW)?,
        [""; 0]
    );
    assert_eq!(collected(&relay, request(NOW, 4, &[])?, NOW)?, [""; 0]);
    // A heartbeat that was already collected cannot be submitted again.
    assert_eq!(relay.submit(beat, NOW), Err(StatusCode::CONFLICT));
    Ok(())
}

#[test]
fn forged_replayed_and_misrouted_envelopes_are_refused() -> Result<()> {
    let relay = relay();
    let mut forged = review(300)?;
    forged.signature = "0".repeat(64);
    assert_eq!(relay.submit(forged, NOW), Err(StatusCode::UNAUTHORIZED));
    assert_eq!(
        relay.submit(summary("other", 1)?, NOW),
        Err(StatusCode::FORBIDDEN)
    );
    assert_eq!(
        relay.submit(heartbeat(NOW, 1)?, NOW + MAX_SKEW_SECONDS + 1),
        Err(StatusCode::CONFLICT)
    );
    // Neither direction accepts the other direction's events.
    let confirmation = sign(ControlEvent::ReviewConfirmed(ReviewConfirmation {
        approval_id: ApprovalId("ap-1".into()),
        scope_snapshot_id: ScopeSnapshotId("lab-1".into()),
        nonce: "1".repeat(64),
        operation_hash: "a".repeat(64),
        reviewer_id: "analyst-1".into(),
        chat_id: 1,
        issued_at: NOW,
    }))?;
    for event in [request(NOW, 1, &[])?, confirmation] {
        assert_eq!(relay.submit(event, NOW), Err(StatusCode::FORBIDDEN));
    }
    let refusal = |request, now| relay.collect(request, now).map(|_| ()).err();
    assert_eq!(
        refusal(heartbeat(NOW, 1)?, NOW),
        Some(StatusCode::FORBIDDEN)
    );
    let mut unsigned = request(NOW, 1, &[])?;
    unsigned.signature.clear();
    assert_eq!(refusal(unsigned, NOW), Some(StatusCode::UNAUTHORIZED));
    // A captured request cannot be used to read the queue again.
    assert_eq!(refusal(request(NOW, 5, &[])?, NOW), None);
    assert_eq!(
        refusal(request(NOW, 5, &[])?, NOW),
        Some(StatusCode::CONFLICT)
    );
    assert_eq!(
        refusal(request(NOW, 6, &[])?, NOW + MAX_SKEW_SECONDS + 1),
        Some(StatusCode::CONFLICT)
    );
    Ok(())
}

#[test]
fn the_queue_is_bounded_and_drops_expired_events() -> Result<()> {
    let relay = relay();
    assert_eq!(relay.submit(review(30)?, NOW), Ok(()));
    for run in 1..MAX_QUEUED_EVENTS {
        assert_eq!(relay.submit(summary("worker", run)?, NOW), Ok(()));
    }
    // The sender learns that a full queue did not take the event; heartbeats still pass.
    let extra = summary("worker", MAX_QUEUED_EVENTS)?;
    assert_eq!(
        relay.submit(extra.clone(), NOW + 29),
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert_eq!(relay.submit(heartbeat(NOW, 1)?, NOW), Ok(()));
    // The review request expired, which frees its place.
    assert_eq!(relay.submit(extra, NOW + 30), Ok(()));
    let later = NOW + MAX_QUEUED_AGE_SECONDS;
    let left = collected(&relay, request(later, 1, &[])?, later)?;
    assert_eq!(left, [heartbeat(NOW, 1)?.signature]);
    Ok(())
}
