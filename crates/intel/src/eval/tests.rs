use domain::DOM_CLUSTER_RADIUS;

use super::*;

const SEEDS: std::ops::RangeInclusive<u64> = 1..=20;

#[test]
fn corpus_is_deterministic_and_balanced() {
    let a = corpus(7, 3);
    let b = corpus(7, 3);
    assert_eq!(a.len(), TEMPLATES.len() * 3);
    assert!(a
        .iter()
        .zip(&b)
        .all(|(x, y)| x.label == y.label && x.html == y.html));
    assert_ne!(corpus(8, 3)[0].html, a[0].html);
    for label in TEMPLATES {
        assert_eq!(a.iter().filter(|page| page.label == label).count(), 3);
    }
}

#[test]
fn pair_metrics_count_merges_and_splits() {
    let labels = ["a", "a", "b", "b"];
    let metrics = pair_metrics(&labels, &[0, 0, 0, 1], 5);
    assert_eq!(metrics.true_merges, 1);
    assert_eq!(metrics.false_merges, 2);
    assert_eq!(metrics.false_splits, 1);
    assert_eq!(metrics.mixed_clusters, 1);
    assert_eq!(metrics.split_labels, 1);
    assert!((metrics.recall - 0.5).abs() < 1e-9);
}

#[test]
fn leader_clustering_matches_the_storage_rule() {
    let base = 0x0f0f_00ff_1234_abcd_u64;
    let clusters = leader_clusters(&[base, base ^ 0b1, base ^ 0b11_1111, !base], 5);
    assert_eq!(clusters, [0, 0, 1, 2]);
}

/// The published calibration (ADR 0007): no false merge at the configured radius on any seed,
/// while the corpus is hard enough to produce false merges at larger radii.
#[test]
fn configured_radius_has_no_false_merges_on_the_labeled_corpus() {
    let mut worst_recall = 1.0f64;
    let mut merges_beyond = 0;
    let mut recall_at_three = 0.0;
    let mut recall_at_configured = 0.0;
    for seed in SEEDS {
        let sweep = sweep(seed, 30, 3..=12);
        let at = |radius: u32| sweep.iter().find(|m| m.radius == radius).cloned().unwrap();
        let configured = at(DOM_CLUSTER_RADIUS);
        assert_eq!(configured.false_merges, 0, "seed {seed}");
        assert_eq!(configured.mixed_clusters, 0, "seed {seed}");
        worst_recall = worst_recall.min(configured.recall);
        merges_beyond += at(12).false_merges;
        recall_at_three += at(3).recall;
        recall_at_configured += configured.recall;
    }
    assert!(worst_recall >= 0.39, "{worst_recall}");
    assert!(
        merges_beyond > 0,
        "the corpus must be able to expose false merges"
    );
    assert!(recall_at_configured > recall_at_three * 1.3);
}
