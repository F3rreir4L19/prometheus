//! `web-inventory`: import katana JSONL or HAR into the offline endpoint inventory (ADR 0007).

use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::{Args, ValueEnum};
use intel::web::{import_har, import_katana, WebImportCounts, MAX_WEB_INPUT_BYTES};
use serde::Serialize;
use storage::{open_local, record_web_run, unix_time_seconds, WebRunAudit, WebRunInput};

use crate::{
    database::{emit, emit_committed},
    passive::{read_bounded, read_scope},
};

#[derive(Clone, Copy, ValueEnum)]
pub enum WebSource {
    Katana,
    Har,
}

#[derive(Args)]
pub struct WebArgs {
    #[arg(long)]
    scope: PathBuf,
    #[arg(long, value_enum)]
    source: WebSource,
    /// katana JSONL (`-jsonl`) or HAR 1.2 file.
    #[arg(long)]
    input: PathBuf,
    /// Report what would be stored without writing.
    #[arg(long)]
    dry_run: bool,
    #[arg(long, required_unless_present = "dry_run")]
    db: Option<PathBuf>,
    /// Stable identifier for this capture and its retries.
    #[arg(long, required_unless_present = "dry_run")]
    run_key: Option<String>,
    /// UTC Unix seconds when the artifact was captured.
    #[arg(long, required_unless_present = "dry_run")]
    observed_at: Option<u64>,
}

#[derive(Default, Serialize)]
struct DeltaCounts {
    new_asset: usize,
    changed_asset: usize,
}

#[derive(Serialize)]
struct WebReport<'a> {
    scope_snapshot_id: &'a str,
    scope_blake3: &'a str,
    collector: &'static str,
    dry_run: bool,
    counts: &'a WebImportCounts,
    deltas: DeltaCounts,
    replayed: bool,
}

impl WebArgs {
    /// The database this run writes to, if any. A dry run writes nothing.
    pub fn written_database(&self) -> Option<&Path> {
        (!self.dry_run).then_some(self.db.as_deref()).flatten()
    }
}

pub async fn inventory(args: WebArgs) -> Result<()> {
    let engine = read_scope(&args.scope)?;
    let input = read_bounded(&args.input, MAX_WEB_INPUT_BYTES)?;
    let now = unix_time_seconds()?;
    let snapshot = engine.snapshot_id();
    let import = match args.source {
        WebSource::Katana => import_katana(&input, &engine, snapshot, now)?,
        WebSource::Har => import_har(&input, &engine, snapshot, now)?,
    };

    let mut deltas = DeltaCounts::default();
    let mut replayed = false;
    if !args.dry_run {
        let db = args.db.as_deref().context("--db is required")?;
        let run_key = args.run_key.as_deref().context("--run-key is required")?;
        let observed_at = args.observed_at.context("--observed-at is required")?;
        ensure!(observed_at <= now, "--observed-at is in the future");
        let pool = open_local(db).await?;
        let result = record_web_run(
            &pool,
            &engine,
            WebRunInput {
                run_key,
                observed_at,
                collector: import.collector,
                endpoints: &import.endpoints,
                audit: WebRunAudit {
                    denied: import.counts.denied,
                    unknown: import.counts.unknown,
                    malformed: import.counts.malformed,
                    refused: import.counts.refused,
                },
            },
            unix_time_seconds,
        )
        .await?;
        replayed = result.replayed;
        for delta in result.deltas {
            match delta.kind {
                domain::DeltaKind::NewAsset => deltas.new_asset += 1,
                domain::DeltaKind::ChangedAsset => deltas.changed_asset += 1,
                _ => {}
            }
        }
    }

    let digest = engine.source_hash().to_hex();
    let line = serde_json::to_string(&WebReport {
        scope_snapshot_id: &snapshot.0,
        scope_blake3: digest.as_str(),
        collector: import.collector.as_str(),
        dry_run: args.dry_run,
        counts: &import.counts,
        deltas,
        replayed,
    })?;
    if args.dry_run {
        emit(line)
    } else {
        emit_committed(line)
    }
}
