//! `cluster-eval`: reproduce the DOM clustering calibration on the labeled corpus (ADR 0007).

use anyhow::{ensure, Result};
use clap::Args;
use domain::{DOM_CLUSTER_RADIUS, DOM_CLUSTER_VERSION};
use intel::eval::{sweep, CORPUS_VERSION};
use serde::Serialize;

#[derive(Args)]
pub struct EvalArgs {
    /// Evaluate seeds 1..=N of the synthetic corpus.
    #[arg(long, default_value_t = 20)]
    seeds: u64,
    #[arg(long, default_value_t = 30)]
    pages_per_template: usize,
    #[arg(long, default_value_t = 16)]
    max_radius: u32,
}

#[derive(Serialize)]
struct RadiusRow {
    corpus: &'static str,
    radius: u32,
    configured: bool,
    seeds: u64,
    seeds_with_false_merges: u64,
    false_merges: usize,
    false_splits: usize,
    mean_recall: f64,
    min_recall: f64,
    mean_precision: f64,
    mean_clusters: f64,
}

pub fn run(args: EvalArgs) -> Result<()> {
    ensure!(
        (1..=100).contains(&args.seeds) && (1..=200).contains(&args.pages_per_template),
        "--seeds must be 1..=100 and --pages-per-template 1..=200"
    );
    ensure!(args.max_radius <= 64, "--max-radius must be at most 64");
    let sweeps: Vec<_> = (1..=args.seeds)
        .map(|seed| sweep(seed, args.pages_per_template, 0..=args.max_radius))
        .collect();
    for radius in 0..=args.max_radius {
        let rows: Vec<_> = sweeps
            .iter()
            .filter_map(|sweep| sweep.iter().find(|m| m.radius == radius))
            .collect();
        let n = rows.len() as f64;
        println!(
            "{}",
            serde_json::to_string(&RadiusRow {
                corpus: CORPUS_VERSION,
                radius,
                configured: radius == DOM_CLUSTER_RADIUS,
                seeds: args.seeds,
                seeds_with_false_merges: rows.iter().filter(|m| m.false_merges > 0).count() as u64,
                false_merges: rows.iter().map(|m| m.false_merges).sum(),
                false_splits: rows.iter().map(|m| m.false_splits).sum(),
                mean_recall: rows.iter().map(|m| m.recall).sum::<f64>() / n,
                min_recall: rows.iter().map(|m| m.recall).fold(1.0, f64::min),
                mean_precision: rows.iter().map(|m| m.precision).sum::<f64>() / n,
                mean_clusters: rows.iter().map(|m| m.clusters as f64).sum::<f64>() / n,
            })?
        );
    }
    eprintln!("configured: {DOM_CLUSTER_VERSION} radius {DOM_CLUSTER_RADIUS}");
    Ok(())
}
