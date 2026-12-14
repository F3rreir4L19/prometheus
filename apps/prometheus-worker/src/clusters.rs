//! `web-clusters`: place fingerprinted pages into reversible DOM clusters (ADR 0007, M3c).

use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::{Args, Subcommand};
use storage::{open_local, rebuild_dom_clusters, split_dom_membership, unix_time_seconds};

use crate::database::emit_committed;

#[derive(Args)]
pub struct ClusterArgs {
    #[arg(long)]
    db: PathBuf,
    #[arg(long)]
    program: String,
    #[command(subcommand)]
    action: ClusterAction,
}

#[derive(Subcommand)]
enum ClusterAction {
    /// Place observations without a live membership. Existing memberships are kept.
    Rebuild,
    /// Reverse a false merge. The observation is kept and placed again by the next rebuild.
    Split {
        #[arg(long)]
        cluster: String,
        #[arg(long)]
        observation: String,
        #[arg(long)]
        reviewer: String,
    },
}

impl ClusterArgs {
    /// Both a rebuild and a split write to the database.
    pub fn written_database(&self) -> &Path {
        &self.db
    }
}

pub async fn run(args: ClusterArgs) -> Result<()> {
    let pool = open_local(&args.db).await?;
    let now = unix_time_seconds()?;
    match args.action {
        ClusterAction::Rebuild => {
            let report = rebuild_dom_clusters(&pool, &args.program, now).await?;
            emit_committed(serde_json::to_string(&report)?)?;
        }
        ClusterAction::Split {
            cluster,
            observation,
            reviewer,
        } => {
            split_dom_membership(&pool, &args.program, &cluster, &observation, &reviewer, now)
                .await?;
            emit_committed(
                serde_json::json!({"split": true, "cluster": cluster, "observation": observation}),
            )?;
        }
    }
    Ok(())
}
