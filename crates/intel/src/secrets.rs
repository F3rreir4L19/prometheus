//! A conservative check for secret-shaped text in content written for people, such as report
//! drafts. It refuses rather than rewrites: the operator redacts and tries again. It cannot prove
//! that text is free of secrets; it stops the common shapes from being persisted.

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretShape {
    PrivateKey,
    AwsAccessKey,
    GithubToken,
    SlackToken,
    Jwt,
    BearerCredential,
    AssignedSecret,
    OpaqueToken,
}

const MIN_OPAQUE_LEN: usize = 32;

fn token_chars(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
}

/// Candidate tokens, without the punctuation that prose puts around them: a sentence-final
/// period or a trailing slash is not part of a credential. Separators inside a token stay.
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_ascii() || !token_chars(c as u8))
        .map(|word| word.trim_matches(|c: char| matches!(c, '.' | '/' | '+' | '-' | '=')))
        .filter(|word| !word.is_empty())
}

fn after_prefix(word: &str, prefix: &str, min: usize) -> bool {
    word.strip_prefix(prefix).is_some_and(|rest| {
        rest.len() >= min && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn aws_key(word: &str) -> bool {
    ["AKIA", "ASIA"].iter().any(|prefix| {
        word.strip_prefix(prefix).is_some_and(|rest| {
            rest.len() == 16
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
    })
}

fn jwt(word: &str) -> bool {
    let parts: Vec<&str> = word.split('.').collect();
    parts.len() == 3
        && parts[0].starts_with("eyJ")
        && parts.iter().all(|part| {
            part.len() >= 8
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A long run mixing upper case, lower case and digits. Hex digests and identifiers in lower
/// case are allowed, so evidence digests can be quoted.
fn opaque(word: &str) -> bool {
    let core = word.trim_end_matches('=');
    core.len() >= MIN_OPAQUE_LEN
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/'))
        && core.bytes().any(|b| b.is_ascii_uppercase())
        && core.bytes().any(|b| b.is_ascii_lowercase())
        && core.bytes().filter(u8::is_ascii_digit).count() >= 4
}

fn assigned(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "password", "passwd", "secret", "api_key", "apikey", "api-key", "token",
    ]
    .iter()
    .any(|name| {
        lower.match_indices(name).any(|(at, _)| {
            let rest = lower[at + name.len()..].trim_start_matches(['"', '\'', ' ']);
            let value = rest
                .strip_prefix('=')
                .or_else(|| rest.strip_prefix(':'))
                .map(|value| value.trim_start_matches([' ', '"', '\'']));
            value.is_some_and(|value| {
                value
                    .bytes()
                    .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b','))
                    .count()
                    >= 8
            })
        })
    })
}

/// The first secret shape found in `text`, if any.
pub fn secret_shape(text: &str) -> Option<SecretShape> {
    if text.contains("PRIVATE KEY-----") {
        return Some(SecretShape::PrivateKey);
    }
    let lower = text.to_ascii_lowercase();
    if ["bearer ", "basic "].iter().any(|scheme| {
        lower.match_indices(scheme).any(|(at, _)| {
            text[at + scheme.len()..]
                .split_whitespace()
                .next()
                .is_some_and(|credential| credential.len() >= 16)
        })
    }) {
        return Some(SecretShape::BearerCredential);
    }
    for word in words(text) {
        if aws_key(word) {
            return Some(SecretShape::AwsAccessKey);
        }
        if ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
            .iter()
            .any(|prefix| after_prefix(word, prefix, 30))
            || after_prefix(word, "github_pat_", 40)
        {
            return Some(SecretShape::GithubToken);
        }
        if ["xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxr-"]
            .iter()
            .any(|prefix| word.starts_with(prefix) && word.len() >= 20)
        {
            return Some(SecretShape::SlackToken);
        }
        if jwt(word) {
            return Some(SecretShape::Jwt);
        }
    }
    if assigned(text) {
        return Some(SecretShape::AssignedSecret);
    }
    words(text).any(opaque).then_some(SecretShape::OpaqueToken)
}

#[cfg(test)]
mod tests {
    use super::{secret_shape, SecretShape::*};

    #[test]
    fn common_secret_shapes_are_found() {
        // Synthetic values built at run time so no token-shaped literal sits in the source.
        let aws = format!("key {}{}", "AKIA", "Q".repeat(16));
        let github = format!("{}{}", "ghp_", "a1".repeat(18));
        let slack = format!("{}{}", "xoxb-", "1234-5678-abcdefgh");
        let jwt = format!("{}.{}.{}", "eyJhbGciOi", "eyJzdWIiOi", "c2lnbmF0dXJl");
        let opaque = format!("session {}", "Ab3dEf7hIj9kLm1nOp5qRs2tUv4wXy6z");
        let cases = [
            ("-----BEGIN RSA PRIVATE KEY-----", PrivateKey),
            (aws.as_str(), AwsAccessKey),
            (github.as_str(), GithubToken),
            (slack.as_str(), SlackToken),
            (jwt.as_str(), Jwt),
            (
                "Authorization: Bearer abcdefghijklmnopqrstu",
                BearerCredential,
            ),
            ("password = hunter2hunter2", AssignedSecret),
            ("api_key: \"0123456789\"", AssignedSecret),
            (opaque.as_str(), OpaqueToken),
        ];
        for (text, shape) in cases {
            assert_eq!(secret_shape(text), Some(shape), "{text}");
            // Prose punctuation around the value does not hide it.
            for wrapped in [
                format!("Use {text}."),
                format!("({text}),"),
                format!("\"{text}\";"),
                format!("{text}/"),
                format!("{text}..."),
            ] {
                assert_eq!(secret_shape(&wrapped), Some(shape), "{wrapped}");
            }
        }
    }

    #[test]
    fn ordinary_report_text_passes() {
        let digest = "blake3:".to_owned() + &"0123456789abcdef".repeat(4);
        for text in [
            "The CNAME for api.example.test points at an unclaimed bucket.",
            "Send GET /v1/users/{int} without a session; the response lists other users.",
            digest.as_str(),
            "The token is rotated on login.",
            "Password reset links do not expire.",
            "Use a bearer token.",
        ] {
            assert_eq!(secret_shape(text), None, "{text}");
        }
    }
}
