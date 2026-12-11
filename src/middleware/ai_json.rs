//! The top-level entries of a JSON object body, found without parsing the document into a value.
//!
//! `ai_token_limit` and `ai_gateway` both edit a request body surgically: the document is never
//! parsed into a value and written back, so key order, number text and every other byte reach the
//! model as the client wrote them. They read a key's value as the byte range it occupies, and
//! replace or add one by splicing bytes.

use std::ops::Range;

use bytes::Bytes;
use serde::de::IgnoredAny;

/// A top-level key of the object and where its value lies in the body.
pub(super) struct Entry {
    pub(super) key: String,
    pub(super) value: Range<usize>,
}

pub(super) fn skip_ws(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

/// Just past the string that starts with the quote at `at`.
fn string_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut next = at + 1;
    loop {
        match bytes.get(next)? {
            b'\\' => next += 2,
            b'"' => return Some(next + 1),
            _ => next += 1,
        }
    }
}

/// Just past the value that starts at `at`.
fn value_end(bytes: &[u8], at: usize) -> Option<usize> {
    match bytes.get(at)? {
        b'"' => string_end(bytes, at),
        b'{' | b'[' => {
            let mut depth = 0_u32;
            let mut next = at;
            loop {
                match bytes.get(next)? {
                    b'"' => {
                        next = string_end(bytes, next)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(next + 1);
                        }
                    }
                    _ => {}
                }
                next += 1;
            }
        }
        _ => {
            let mut next = at;
            while bytes.get(next).is_some_and(|byte| {
                !matches!(byte, b',' | b'}' | b']') && !byte.is_ascii_whitespace()
            }) {
                next += 1;
            }
            Some(next)
        }
    }
}

/// The top-level entries of a body that is one valid JSON object, `None` for anything else.
pub(super) fn entries(bytes: &[u8]) -> Option<Vec<Entry>> {
    serde_json::from_slice::<IgnoredAny>(bytes).ok()?;
    let mut at = skip_ws(bytes, 0);
    if bytes.get(at) != Some(&b'{') {
        return None;
    }
    at += 1;
    let mut out = Vec::new();
    loop {
        at = skip_ws(bytes, at);
        match bytes.get(at)? {
            b'}' => return Some(out),
            b'"' => {}
            _ => return None,
        }
        let key_end = string_end(bytes, at)?;
        let key: String = serde_json::from_slice(bytes.get(at..key_end)?).ok()?;
        at = skip_ws(bytes, key_end);
        if bytes.get(at) != Some(&b':') {
            return None;
        }
        at = skip_ws(bytes, at + 1);
        let end = value_end(bytes, at)?;
        out.push(Entry {
            key,
            value: at..end,
        });
        at = skip_ws(bytes, end);
        match bytes.get(at)? {
            b',' => at += 1,
            b'}' => {}
            _ => return None,
        }
    }
}

/// `body` with `range` replaced by `with`.
pub(super) fn splice(body: &[u8], range: Range<usize>, with: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(body.len() + with.len());
    out.extend_from_slice(body.get(..range.start).unwrap_or_default());
    out.extend_from_slice(with);
    out.extend_from_slice(body.get(range.end..).unwrap_or_default());
    Bytes::from(out)
}
