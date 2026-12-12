use super::*;

fn page(title: &str, items: usize, extra: &str) -> String {
    let rows: String = (0..items)
        .map(|i| {
            format!(
                "<li class=\"row\" data-id=\"{i}\"><a href=\"/item/{i}\">Item {i} {title}</a></li>"
            )
        })
        .collect();
    format!(
        "<!doctype html><html><head><title>{title}</title><meta name=\"csrf\" content=\"{title}\">\
         <script nonce=\"{title}\">var s='</ul><div>';</script></head>\
         <body><header><nav><a href=\"/\">Home</a></nav></header><main><h1>{title}</h1><ul>{rows}</ul>{extra}</main>\
         <footer><p>Footer</p></footer></body></html>"
    )
}

#[test]
fn text_values_nonces_and_script_contents_do_not_move_the_fingerprint() {
    let a = dom_fingerprint(&page("Alpha", 5, ""));
    let b = dom_fingerprint(&page("Completely different text and nonce", 5, ""));
    assert_eq!(a.structural_hash, b.structural_hash);
    assert_eq!(a.simhash, b.simhash);

    let tricky = dom_fingerprint(
        "<div><script>document.write('<form><input></form>')</script>\
         <textarea><b>no</b></textarea><!-- <table> --><p>x</p></div>",
    );
    let plain = dom_fingerprint("<div><script></script><textarea></textarea><p>y</p></div>");
    assert_eq!(tricky.structural_hash, plain.structural_hash);
}

#[test]
fn attribute_order_and_case_are_normalized() {
    let a = dom_fingerprint("<A HREF=1 ID=2 id=3>x</A>");
    let b = dom_fingerprint("<a id=9 href=8>y</a>");
    assert_eq!(a.structural_hash, b.structural_hash);
}

#[test]
fn small_structural_changes_stay_near_and_different_templates_stay_far() {
    let base = dom_fingerprint(&page("A", 20, "")).simhash.unwrap();
    let one_more_row = dom_fingerprint(&page("A", 21, "")).simhash.unwrap();
    let with_banner = dom_fingerprint(&page("A", 20, "<aside><p>Banner</p></aside>"))
        .simhash
        .unwrap();
    let login = dom_fingerprint(
        "<html><body><form action=/login method=post><label>User</label><input name=u>\
         <label>Pass</label><input type=password name=p><button>Go</button></form></body></html>",
    )
    .simhash
    .unwrap();
    assert!(
        hamming(base, one_more_row) <= 3,
        "{}",
        hamming(base, one_more_row)
    );
    assert!(
        hamming(base, with_banner) <= 8,
        "{}",
        hamming(base, with_banner)
    );
    assert!(hamming(base, login) > 12, "{}", hamming(base, login));
}

#[test]
fn empty_and_tiny_documents_are_handled() {
    let empty = dom_fingerprint("just text, no tags");
    assert_eq!(empty.tokens, 0);
    assert_eq!(empty.simhash, None);
    let tiny = dom_fingerprint("<p>x</p>");
    assert_eq!(tiny.tokens, 2);
    assert!(tiny.simhash.is_some());
}

#[test]
fn token_limit_truncates_and_marks() {
    let huge = "<i></i>".repeat(MAX_DOM_TOKENS);
    let fingerprint = dom_fingerprint(&huge);
    assert_eq!(fingerprint.tokens, MAX_DOM_TOKENS);
    assert!(fingerprint.truncated);
}
