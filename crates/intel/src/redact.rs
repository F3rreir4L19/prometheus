//! `web-body/1`, the deterministic redaction profile for web content, paths and route shapes.

pub const REDACTION_PROFILE: &str = "web-body/1";

/// `web-body/1`: replace e-mails, JWTs, long hex runs and long mixed-case tokens.
pub fn redact_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || "-_.+/=@".contains(ch) {
            run.push(ch);
        } else {
            flush_run(&mut run, &mut out);
            out.push(ch);
        }
    }
    flush_run(&mut run, &mut out);
    out
}

fn flush_run(run: &mut String, out: &mut String) {
    if run.is_empty() {
        return;
    }
    out.push_str(&redact_run(run));
    run.clear();
}

fn redact_run(run: &str) -> String {
    if is_email(run) {
        return "[email]".to_owned();
    }
    if run.starts_with("eyJ") && run.matches('.').count() == 2 {
        return "[jwt]".to_owned();
    }
    let mut out = String::with_capacity(run.len());
    let mut piece = String::new();
    for ch in run.chars() {
        if "./+=@".contains(ch) {
            out.push_str(&redact_piece(&piece));
            piece.clear();
            out.push(ch);
        } else {
            piece.push(ch);
        }
    }
    out.push_str(&redact_piece(&piece));
    out
}

fn redact_piece(piece: &str) -> String {
    let hex = piece.len() >= 32 && piece.bytes().all(|b| b.is_ascii_hexdigit());
    let token = piece.len() >= 24
        && piece.bytes().any(|b| b.is_ascii_uppercase())
        && piece.bytes().any(|b| b.is_ascii_lowercase())
        && piece.bytes().any(|b| b.is_ascii_digit());
    if hex {
        "[hex]".to_owned()
    } else if token {
        "[token]".to_owned()
    } else {
        piece.to_owned()
    }
}

fn is_email(run: &str) -> bool {
    let Some((local, domain)) = run.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}
