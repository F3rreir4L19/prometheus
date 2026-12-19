use std::{
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use domain::{Action, Decision};
use scope_engine::Verdict;
use serde::Serialize;

mod approval;
mod calibration;
mod clusters;
mod control;
mod dashboard;
mod database;
mod eval;
mod finding;
mod passive;
mod platforms;
mod relay;
mod report;
mod web;

#[derive(Parser)]
#[command(about = "Prometheus scope audit and local asset inventory")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(long_flag = "shadow-mode")]
    ShadowMode {
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        targets: PathBuf,
        #[arg(long, value_enum)]
        action: CliAction,
    },
    /// Publish a reviewed YAML revision as the active policy for its program.
    PublishScope {
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        db: PathBuf,
    },
    /// Normalize an official platform scope into a document for review. Never publishes.
    ImportPlatformScope(platforms::ImportArgs),
    /// Synchronize a local or passive provider inventory and calculate deltas.
    PassiveSync(passive::SyncArgs),
    /// Import katana JSONL or HAR into the offline endpoint inventory.
    WebInventory(web::WebArgs),
    /// Place fingerprinted pages into reversible DOM clusters, or split a false merge.
    WebClusters(clusters::ClusterArgs),
    /// Reproduce the DOM clustering calibration on the labeled synthetic corpus.
    ClusterEval(eval::EvalArgs),
    /// Issue review approvals and apply signed confirmations from the control plane.
    Approval(approval::ApprovalArgs),
    /// Serve the loopback review API that applies signed confirmations.
    ServeReview(approval::ServeReviewArgs),
    /// Send periodic signed heartbeats to the control plane.
    Heartbeat(control::HeartbeatArgs),
    /// Back up, verify and restore the local database, and run timed restore drills.
    Db(database::DbArgs),
    /// Open candidate findings, cite evidence and step them through review.
    Finding(finding::FindingArgs),
    /// Save report drafts whose claims cite evidence, and render them for review.
    Report(report::ReportArgs),
    /// Write the operator dashboard: aggregated figures only, as static HTML or JSON.
    Dashboard(dashboard::DashboardArgs),
    /// Compare analysis dispositions with human verdicts (ADR 0015).
    Calibration(calibration::CalibrationArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum CliAction {
    Passive,
    Dns,
    Http,
    Crawl,
    SafeScan,
    Oob,
}

impl From<CliAction> for Action {
    fn from(action: CliAction) -> Self {
        match action {
            CliAction::Passive => Self::Passive,
            CliAction::Dns => Self::Dns,
            CliAction::Http => Self::Http,
            CliAction::Crawl => Self::Crawl,
            CliAction::SafeScan => Self::SafeScan,
            CliAction::Oob => Self::Oob,
        }
    }
}

#[derive(Serialize)]
struct AuditRow<'a> {
    scope_snapshot_id: &'a str,
    scope_blake3: &'a str,
    evaluated_at: u64,
    action: Action,
    line: usize,
    hop: usize,
    #[serde(flatten)]
    verdict: Verdict<'a>,
}

#[derive(Default, Serialize)]
struct Summary {
    allow: usize,
    deny: usize,
    unknown: usize,
}

/// Longest target line Shadow Mode evaluates; a longer one is malformed.
const MAX_TARGET_LINE_BYTES: usize = 64 * 1024;

/// Read one line into `line` without holding more than `MAX_TARGET_LINE_BYTES`.
/// Returns `None` at end of input, `Some(false)` for an oversized line.
fn next_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<Option<bool>> {
    line.clear();
    let mut fits = true;
    let mut read_any = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(read_any.then_some(fits));
        }
        read_any = true;
        let (chunk, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(end) => (&available[..end], end + 1),
            None => (available, available.len()),
        };
        if fits && line.len() + chunk.len() <= MAX_TARGET_LINE_BYTES {
            line.extend_from_slice(chunk);
        } else {
            fits = false;
            line.clear();
        }
        let newline = done > chunk.len();
        reader.consume(done);
        if newline {
            return Ok(Some(fits));
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let Cli { command } = Cli::parse();
    match command {
        Command::ShadowMode {
            scope,
            targets,
            action,
        } => shadow(&scope, &targets, action.into()),
        Command::ImportPlatformScope(args) => platforms::import(args).await,
        Command::WebInventory(args) => {
            let db = args.written_database().map(Path::to_path_buf);
            let result = web::inventory(args).await;
            database::track(db.as_deref(), "web-inventory", result).await
        }
        Command::WebClusters(args) => {
            let db = args.written_database().to_path_buf();
            let result = clusters::run(args).await;
            database::track(Some(&db), "web-clusters", result).await
        }
        Command::ClusterEval(args) => eval::run(args),
        Command::Approval(args) => approval::run(args).await,
        Command::ServeReview(args) => approval::serve(args).await,
        Command::PublishScope { scope, db } => {
            let result = passive::publish_scope(&scope, &db).await;
            database::track(Some(&db), "publish-scope", result).await
        }
        Command::PassiveSync(args) => {
            let db = args.written_database().map(Path::to_path_buf);
            let result = passive::sync(args).await;
            database::track(db.as_deref(), "passive-sync", result).await
        }
        Command::Heartbeat(args) => control::heartbeat(args).await,
        Command::Db(args) => database::run(args).await,
        Command::Finding(args) => {
            let db = args.written_database().map(Path::to_path_buf);
            let result = finding::run(args).await;
            database::track(db.as_deref(), "finding", result).await
        }
        Command::Report(args) => {
            let db = args.written_database().map(Path::to_path_buf);
            let result = report::run(args).await;
            database::track(db.as_deref(), "report", result).await
        }
        Command::Dashboard(args) => dashboard::run(args).await,
        Command::Calibration(args) => {
            let db = args.written_database().map(Path::to_path_buf);
            let result = calibration::run(args).await;
            database::track(db.as_deref(), "calibration", result).await
        }
    }
}

fn shadow(scope: &Path, targets: &Path, action: Action) -> Result<()> {
    let engine = passive::read_scope(scope)?;
    let hash = engine.source_hash().to_hex();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut targets = BufReader::new(File::open(targets).context("could not open target input")?);
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut summary = Summary::default();

    let mut raw = Vec::new();
    for index in 0.. {
        // An oversized line is reported as one malformed target and never buffered whole.
        let parsed =
            match next_line(&mut targets, &mut raw).context("could not read target input")? {
                None => break,
                Some(false) => None,
                Some(true) => std::str::from_utf8(&raw).ok().map(str::trim),
            };
        if parsed.is_some_and(|line| line.is_empty() || line.starts_with('#')) {
            continue;
        }
        let legs = parsed.unwrap_or("").split(" -> ");
        for (hop, target) in legs.enumerate() {
            let verdict = if hop == 0 {
                engine.evaluate(engine.snapshot_id(), now, action, target)
            } else {
                engine.evaluate_redirect_hop(engine.snapshot_id(), now, action, target)
            };
            let allowed = verdict.is_allowed();
            match verdict.decision {
                Decision::Allow => summary.allow += 1,
                Decision::Deny => summary.deny += 1,
                Decision::Unknown => summary.unknown += 1,
            }
            serde_json::to_writer(
                &mut out,
                &AuditRow {
                    scope_snapshot_id: &engine.snapshot_id().0,
                    scope_blake3: hash.as_str(),
                    evaluated_at: now,
                    action,
                    line: index + 1,
                    hop,
                    verdict,
                },
            )?;
            writeln!(out)?;
            if !allowed {
                break;
            }
        }
    }
    writeln!(out, "{{\"summary\":{}}}", serde_json::to_string(&summary)?)?;
    out.flush()?;
    Ok(())
}
