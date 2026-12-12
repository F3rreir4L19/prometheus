//! Structural DOM fingerprints (ADR 0007, M3c). Only tag names and attribute names count:
//! text, attribute values, comments and raw-text contents (`script`, `style`, `textarea`...)
//! never reach the fingerprint, so page data and nonces cannot move it.

use std::cell::RefCell;

use html5ever::tokenizer::{
    states::RawKind, BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer,
    TokenizerOpts,
};
use serde::Serialize;

pub const DOM_STRUCTURE_VERSION: &str = "dom-structure/1";
pub const SIMHASH_VERSION: &str = "simhash64-shingle4/1";
pub const MAX_DOM_TOKENS: usize = 100_000;
const SHINGLE: usize = 4;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DomFingerprint {
    /// BLAKE3 of the tag skeleton under `DOM_STRUCTURE_VERSION`.
    pub structural_hash: String,
    /// 64-bit SimHash over 4-token shingles, `None` for documents without tags.
    pub simhash: Option<u64>,
    pub tokens: usize,
    pub truncated: bool,
}

struct Sink {
    tokens: RefCell<Vec<String>>,
    truncated: RefCell<bool>,
}

impl TokenSink for Sink {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        let Token::TagToken(tag) = token else {
            return TokenSinkResult::Continue;
        };
        let mut tokens = self.tokens.borrow_mut();
        if tokens.len() >= MAX_DOM_TOKENS {
            *self.truncated.borrow_mut() = true;
            return TokenSinkResult::Continue;
        }
        let name = tag.name.to_ascii_lowercase().to_string();
        match tag.kind {
            TagKind::StartTag => {
                let mut attributes: Vec<String> = tag
                    .attrs
                    .iter()
                    .map(|attribute| attribute.name.local.to_ascii_lowercase().to_string())
                    .collect();
                attributes.sort();
                attributes.dedup();
                tokens.push(format!("<{name} {}>", attributes.join(",")));
                // The tokenizer alone does not switch states; tell it which elements hold raw text.
                match name.as_str() {
                    "script" => TokenSinkResult::RawData(RawKind::ScriptData),
                    "style" | "xmp" | "iframe" | "noembed" | "noframes" => {
                        TokenSinkResult::RawData(RawKind::Rawtext)
                    }
                    "textarea" | "title" => TokenSinkResult::RawData(RawKind::Rcdata),
                    "plaintext" => TokenSinkResult::Plaintext,
                    _ => TokenSinkResult::Continue,
                }
            }
            TagKind::EndTag => {
                tokens.push(format!("</{name}>"));
                TokenSinkResult::Continue
            }
        }
    }
}

pub fn dom_fingerprint(html: &str) -> DomFingerprint {
    let tokenizer = Tokenizer::new(
        Sink {
            tokens: RefCell::new(Vec::new()),
            truncated: RefCell::new(false),
        },
        TokenizerOpts::default(),
    );
    let queue = BufferQueue::default();
    queue.push_back(html.into());
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    let tokens = tokenizer.sink.tokens.take();
    let truncated = tokenizer.sink.truncated.take();

    let mut hasher = blake3::Hasher::new();
    hasher.update(DOM_STRUCTURE_VERSION.as_bytes());
    for token in &tokens {
        hasher.update(b"\n");
        hasher.update(token.as_bytes());
    }
    DomFingerprint {
        structural_hash: hasher.finalize().to_hex().to_string(),
        simhash: simhash(&tokens),
        tokens: tokens.len(),
        truncated,
    }
}

fn simhash(tokens: &[String]) -> Option<u64> {
    if tokens.is_empty() {
        return None;
    }
    let window = SHINGLE.min(tokens.len());
    let mut weights = [0i64; 64];
    for shingle in tokens.windows(window) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SIMHASH_VERSION.as_bytes());
        for token in shingle {
            hasher.update(b"\n");
            hasher.update(token.as_bytes());
        }
        let digest = hasher.finalize();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest.as_bytes()[..8]);
        let feature = u64::from_le_bytes(bytes);
        for (bit, weight) in weights.iter_mut().enumerate() {
            *weight += if feature >> bit & 1 == 1 { 1 } else { -1 };
        }
    }
    Some(
        weights
            .iter()
            .enumerate()
            .filter(|(_, weight)| **weight > 0)
            .fold(0u64, |acc, (bit, _)| acc | 1 << bit),
    )
}

pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
