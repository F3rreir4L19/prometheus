use std::{env, future, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{anyhow, ensure, Context, Result};
use clap::{Parser, Subcommand};
use prometheus_control::{
    drain_notifications, drain_review_prompts, parse_reviewers, ControlPlane, ReviewDesk,
    ReviewPrompt, Telegram, WorkerEventCollector, WorkerReviewClient,
};
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(about = "Prometheus read-only control plane")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the local control API and monitor worker liveness.
    Serve {
        /// Bind the control API to a loopback address.
        #[arg(long, default_value = "127.0.0.1:8765")]
        listen: SocketAddr,
        #[arg(long, default_value_t = 45, value_parser = clap::value_parser!(u64).range(2..=3600))]
        ttl_secs: u64,
        /// How often to collect events from PROMETHEUS_WORKER_EVENTS_URL, when it is set.
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=300))]
        collect_secs: u64,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Some(Command::Serve {
            listen,
            ttl_secs,
            collect_secs,
        }) => serve(listen, ttl_secs, collect_secs).await,
        None => {
            println!("prometheus-control: offline bootstrap");
            Ok(())
        }
    }
}

async fn serve(listen: SocketAddr, ttl_secs: u64, collect_secs: u64) -> Result<()> {
    ensure!(
        listen.ip().is_loopback(),
        "control API requires a loopback listener"
    );
    let worker =
        env::var("PROMETHEUS_WORKER_ID").map_err(|_| anyhow!("missing worker identity"))?;
    let key_id =
        env::var("PROMETHEUS_CONTROL_KEY_ID").map_err(|_| anyhow!("missing control key ID"))?;
    let key =
        env::var("PROMETHEUS_CONTROL_KEY").map_err(|_| anyhow!("missing control signing key"))?;
    let reviews = review_settings()?;
    let (desk, prompts, worker_client) = match reviews {
        Some((desk, prompts, client)) => (Some(Arc::new(desk)), Some(prompts), Some(client)),
        None => (None, None, None),
    };
    let (plane, notices) =
        ControlPlane::new(worker, key_id, key.into_bytes(), ttl_secs, desk.clone())?;
    let collector = match env::var("PROMETHEUS_WORKER_EVENTS_URL") {
        Ok(url) => {
            ensure!(
                collect_secs < ttl_secs,
                "events must be collected more often than the heartbeat TTL"
            );
            Some(WorkerEventCollector::new(&url, plane.clone())?)
        }
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => return Err(anyhow!("invalid worker events URL")),
    };
    let mut telegram = Telegram::from_environment()?;
    if let (Some(desk), Some(client)) = (desk, worker_client) {
        let Some(bot) = telegram.take() else {
            return Err(anyhow!("review buttons require Telegram"));
        };
        telegram = Some(bot.with_reviews(desk, client));
    }
    let prompts = async {
        match prompts {
            Some(prompts) => drain_review_prompts(prompts, telegram.as_ref()).await,
            None => future::pending().await,
        }
    };
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .context("could not bind control listener")?;
    let poll = async {
        match telegram.as_ref() {
            Some(telegram) => telegram.poll().await,
            None => future::pending().await,
        }
    };
    let collect = async {
        match collector {
            Some(collector) => collector.run(Duration::from_secs(collect_secs)).await,
            None => future::pending().await,
        }
    };
    tokio::select! {
        result = axum::serve(listener, plane.router()) => result.context("control listener failed"),
        _ = plane.watchdog() => Ok(()),
        _ = drain_notifications(notices, telegram.as_ref()) => Ok(()),
        _ = poll => Ok(()),
        _ = prompts => Ok(()),
        _ = collect => Ok(()),
    }
}

type ReviewSettings = (ReviewDesk, mpsc::Receiver<ReviewPrompt>, WorkerReviewClient);

/// Human review is off unless every review variable is set; a partial setup is an error.
fn review_settings() -> Result<Option<ReviewSettings>> {
    let names = [
        "PROMETHEUS_REVIEW_KEY_ID",
        "PROMETHEUS_REVIEW_KEY",
        "PROMETHEUS_REVIEWERS",
        "PROMETHEUS_WORKER_REVIEW_URL",
    ];
    let values: Vec<Option<String>> = names.iter().map(|name| env::var(name).ok()).collect();
    if values.iter().all(Option::is_none) {
        return Ok(None);
    }
    let [Some(key_id), Some(key), Some(reviewers), Some(url)] =
        <[Option<String>; 4]>::try_from(values).map_err(|_| anyhow!("review settings"))?
    else {
        return Err(anyhow!("human review requires all of {}", names.join(", ")));
    };
    let (desk, prompts) = ReviewDesk::new(key_id, key.into_bytes(), parse_reviewers(&reviewers)?)?;
    Ok(Some((desk, prompts, WorkerReviewClient::new(&url)?)))
}
