//! Labeled synthetic corpus and pairwise metrics for DOM clustering (ADR 0007, M3d).
//! Everything is deterministic for a given seed, so published numbers can be reproduced.

use serde::Serialize;

use crate::dom::{dom_fingerprint, hamming};

pub const CORPUS_VERSION: &str = "dom-corpus/1";

/// SplitMix64: small, deterministic, good enough to vary synthetic pages.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, low: usize, high: usize) -> usize {
        let span = (high - low + 1) as u64;
        low + (self.next() % span) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn word(&mut self) -> String {
        const WORDS: [&str; 12] = [
            "alpha", "orbit", "lumen", "cedar", "quartz", "delta", "ember", "nova", "pixel",
            "harbor", "sable", "tundra",
        ];
        WORDS[(self.next() % WORDS.len() as u64) as usize].to_owned()
    }
}

#[derive(Clone, Debug)]
pub struct LabeledPage {
    pub label: &'static str,
    pub html: String,
}

/// The templates. Pairs such as product list / blog index and login / settings are deliberately
/// close in structure; list lengths, optional blocks, text, nonces and script contents vary.
pub const TEMPLATES: [&str; 10] = [
    "product_list",
    "product_detail",
    "login",
    "settings",
    "article",
    "blog_index",
    "search_results",
    "dashboard_table",
    "error_404",
    "checkout",
];

fn chrome(rng: &mut Rng, title: &str, main: &str) -> String {
    let nonce = format!("{:016x}", rng.next());
    let banner = if rng.chance(30) {
        "<div class=\"banner\"><p>Holiday sale</p><a href=\"/sale\">Shop</a></div>"
    } else {
        ""
    };
    let cookie = if rng.chance(40) {
        "<div id=\"cookie\"><p>We use cookies</p><button>OK</button></div>"
    } else {
        ""
    };
    let crumbs = if rng.chance(50) {
        "<ol class=\"crumbs\"><li><a href=\"/\">Home</a></li><li>Here</li></ol>"
    } else {
        ""
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>\
         <link rel=\"stylesheet\" href=\"/app.css\"><script nonce=\"{nonce}\">window.__s='{nonce}</div>';</script></head>\
         <body><header class=\"top\"><a class=\"logo\" href=\"/\">Acme</a><nav><a href=\"/a\">A</a><a href=\"/b\">B</a><a href=\"/c\">C</a></nav></header>\
         {banner}{crumbs}<main>{main}</main>{cookie}\
         <footer><p>Acme Inc</p><a href=\"/terms\">Terms</a><a href=\"/privacy\">Privacy</a></footer></body></html>"
    )
}

fn page(rng: &mut Rng, label: &'static str) -> String {
    let title = rng.word();
    let main = match label {
        "product_list" => {
            let items: String = (0..rng.range(4, 40))
                .map(|i| {
                    format!(
                        "<li class=\"product\"><a href=\"/p/{i}\"><img src=\"/i/{i}.png\" alt=\"\"><span class=\"name\">{}</span></a><span class=\"price\">$9</span></li>",
                        rng.word()
                    )
                })
                .collect();
            format!("<h1>{title}</h1><div class=\"filters\"><select name=\"sort\"><option>A</option></select></div><ul class=\"grid\">{items}</ul>")
        }
        "product_detail" => {
            let specs: String = (0..rng.range(2, 12))
                .map(|_| format!("<tr><th>{}</th><td>{}</td></tr>", rng.word(), rng.word()))
                .collect();
            format!("<div class=\"gallery\"><img src=\"/a.png\" alt=\"\"><img src=\"/b.png\" alt=\"\"></div><h1>{title}</h1><p class=\"price\">$9</p><form action=\"/cart\" method=\"post\"><input type=\"number\" name=\"qty\"><button>Add</button></form><table class=\"specs\">{specs}</table>")
        }
        "login" => {
            let sso = if rng.chance(50) {
                "<a class=\"sso\" href=\"/sso\">SSO</a>"
            } else {
                ""
            };
            format!("<h1>Sign in</h1><form action=\"/login\" method=\"post\"><label>User</label><input name=\"u\"><label>Password</label><input type=\"password\" name=\"p\"><button>Sign in</button></form>{sso}<a href=\"/reset\">Forgot?</a>")
        }
        "settings" => {
            let fields: String = (0..rng.range(3, 10))
                .map(|_| {
                    format!(
                        "<label>{}</label><input name=\"{}\">",
                        rng.word(),
                        rng.word()
                    )
                })
                .collect();
            format!("<h1>Settings</h1><aside><ul><li><a href=\"/s/1\">Profile</a></li><li><a href=\"/s/2\">Security</a></li></ul></aside><form action=\"/settings\" method=\"post\">{fields}<button>Save</button></form>")
        }
        "article" => {
            let paragraphs: String = (0..rng.range(3, 25))
                .map(|_| {
                    if rng.chance(15) {
                        "<figure><img src=\"/f.png\" alt=\"\"><figcaption>Fig</figcaption></figure>"
                            .to_owned()
                    } else {
                        format!("<p>{} {} {}</p>", rng.word(), rng.word(), rng.word())
                    }
                })
                .collect();
            format!("<article><h1>{title}</h1><p class=\"byline\">By <a href=\"/u\">x</a></p>{paragraphs}</article><section class=\"comments\"><h2>Comments</h2></section>")
        }
        "blog_index" => {
            let posts: String = (0..rng.range(3, 20))
                .map(|i| format!("<li class=\"post\"><h2><a href=\"/b/{i}\">{}</a></h2><p class=\"excerpt\">{}</p></li>", rng.word(), rng.word()))
                .collect();
            format!("<h1>Blog</h1><ul class=\"posts\">{posts}</ul><nav class=\"pager\"><a href=\"?p=2\">Next</a></nav>")
        }
        "search_results" => {
            let results: String = (0..rng.range(0, 30))
                .map(|i| format!("<div class=\"result\"><a href=\"/r/{i}\">{}</a><cite>acme.test</cite><p>{}</p></div>", rng.word(), rng.word()))
                .collect();
            format!("<form action=\"/search\"><input name=\"q\"><button>Go</button></form><p class=\"count\">Results</p>{results}")
        }
        "dashboard_table" => {
            let rows: String = (0..rng.range(5, 50))
                .map(|_| format!("<tr><td>{}</td><td>{}</td><td><span class=\"badge\">ok</span></td><td><a href=\"/e\">Edit</a></td></tr>", rng.word(), rng.word()))
                .collect();
            format!("<div class=\"cards\"><div class=\"card\"><h3>Users</h3><p>1</p></div><div class=\"card\"><h3>Errors</h3><p>2</p></div></div><table class=\"data\"><thead><tr><th>A</th><th>B</th><th>C</th><th>D</th></tr></thead><tbody>{rows}</tbody></table>")
        }
        "error_404" => format!(
            "<div class=\"error\"><h1>404</h1><p>{title} not found</p><a href=\"/\">Back</a></div>"
        ),
        _ => {
            let lines: String = (0..rng.range(1, 8))
                .map(|_| format!("<tr><td>{}</td><td>1</td><td>$9</td></tr>", rng.word()))
                .collect();
            format!("<h1>Checkout</h1><table class=\"cart\">{lines}</table><form action=\"/pay\" method=\"post\"><fieldset><legend>Address</legend><input name=\"street\"><input name=\"city\"></fieldset><fieldset><legend>Card</legend><input name=\"card\"><input name=\"cvc\"></fieldset><button>Pay</button></form>")
        }
    };
    chrome(rng, &title, &main)
}

pub fn corpus(seed: u64, pages_per_template: usize) -> Vec<LabeledPage> {
    let mut rng = Rng(seed);
    let mut pages = Vec::with_capacity(TEMPLATES.len() * pages_per_template);
    for _ in 0..pages_per_template {
        for label in TEMPLATES {
            pages.push(LabeledPage {
                label,
                html: page(&mut rng, label),
            });
        }
    }
    pages
}

/// The same leader clustering as `storage::rebuild_dom_clusters`, in input order.
pub fn leader_clusters(simhashes: &[u64], radius: u32) -> Vec<usize> {
    let mut leaders: Vec<u64> = Vec::new();
    simhashes
        .iter()
        .map(|&value| {
            match leaders
                .iter()
                .position(|&leader| hamming(leader, value) <= radius)
            {
                Some(cluster) => cluster,
                None => {
                    leaders.push(value);
                    leaders.len() - 1
                }
            }
        })
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct PairMetrics {
    pub radius: u32,
    pub pages: usize,
    pub clusters: usize,
    /// Pairs placed together whose labels differ.
    pub false_merges: usize,
    /// Pairs with the same label placed apart.
    pub false_splits: usize,
    pub true_merges: usize,
    /// true merges / (true + false merges), 1.0 when nothing was merged.
    pub precision: f64,
    /// true merges / same-label pairs.
    pub recall: f64,
    /// Labels spread over more than one cluster.
    pub split_labels: usize,
    /// Clusters that hold more than one label.
    pub mixed_clusters: usize,
}

pub fn pair_metrics(labels: &[&str], clusters: &[usize], radius: u32) -> PairMetrics {
    let mut metrics = PairMetrics {
        radius,
        pages: labels.len(),
        clusters: clusters.iter().max().map_or(0, |max| max + 1),
        ..PairMetrics::default()
    };
    let mut same_label = 0usize;
    for i in 0..labels.len() {
        for j in i + 1..labels.len() {
            let together = clusters[i] == clusters[j];
            let same = labels[i] == labels[j];
            same_label += usize::from(same);
            match (together, same) {
                (true, true) => metrics.true_merges += 1,
                (true, false) => metrics.false_merges += 1,
                (false, true) => metrics.false_splits += 1,
                (false, false) => {}
            }
        }
    }
    let merged = metrics.true_merges + metrics.false_merges;
    metrics.precision = if merged == 0 {
        1.0
    } else {
        metrics.true_merges as f64 / merged as f64
    };
    metrics.recall = if same_label == 0 {
        1.0
    } else {
        metrics.true_merges as f64 / same_label as f64
    };
    let mut label_clusters =
        std::collections::BTreeMap::<&str, std::collections::BTreeSet<usize>>::new();
    let mut cluster_labels =
        std::collections::BTreeMap::<usize, std::collections::BTreeSet<&str>>::new();
    for (label, cluster) in labels.iter().zip(clusters) {
        label_clusters.entry(label).or_default().insert(*cluster);
        cluster_labels.entry(*cluster).or_default().insert(label);
    }
    metrics.split_labels = label_clusters.values().filter(|set| set.len() > 1).count();
    metrics.mixed_clusters = cluster_labels.values().filter(|set| set.len() > 1).count();
    metrics
}

/// Fingerprint the corpus and evaluate every radius in the range.
pub fn sweep(
    seed: u64,
    pages_per_template: usize,
    radii: std::ops::RangeInclusive<u32>,
) -> Vec<PairMetrics> {
    let pages = corpus(seed, pages_per_template);
    let labels: Vec<&str> = pages.iter().map(|page| page.label).collect();
    let simhashes: Vec<u64> = pages
        .iter()
        .map(|page| dom_fingerprint(&page.html).simhash.unwrap_or_default())
        .collect();
    radii
        .map(|radius| pair_metrics(&labels, &leader_clusters(&simhashes, radius), radius))
        .collect()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
