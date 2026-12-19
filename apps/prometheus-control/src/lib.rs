//! Read-only worker health and aggregate notifications.

mod collect;
mod control;
mod notifications;
mod review;

use axum::{http::StatusCode, routing::get, Router};

pub use collect::{CollectSettingsError, WorkerEventCollector};
pub use control::{ControlPlane, ControlSettingsError};
pub use notifications::{
    drain_notifications, drain_review_prompts, Notice, NoticeReceivers, Telegram,
};
pub use review::{
    parse_reviewers, CallbackError, Delivery, RegisterError, ReviewDesk, ReviewPrompt,
    ReviewSettingsError, WorkerReviewClient,
};

pub fn health_router() -> Router {
    Router::new().route("/healthz", get(|| async { StatusCode::OK }))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn health_only() {
        for (path, status) in [("/healthz", StatusCode::OK), ("/", StatusCode::NOT_FOUND)] {
            let request = Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("request");
            let response = health_router()
                .oneshot(request)
                .await
                .expect("router response");
            assert_eq!(response.status(), status);
        }
    }
}
