//! What to do to a JSON request body so the model reports its token usage while it streams.
//!
//! A streamed chat completion carries `usage` only when the request has
//! `stream_options.include_usage: true`. When the client did not set it, podgate adds it to the
//! bytes that go to the model and takes the usage-only chunk out of the answer
//! ([`super::sse`]). The edit is surgical: the document is never parsed into a value and
//! written back, so key order, number text and every other byte reach the model as the client
//! wrote them.
//!
//! The body is left alone (and the answer is counted by the estimate when the model reports
//! nothing) when it is not one JSON object, when it repeats a key podgate reads (a duplicate
//! could make podgate's view differ from the model's), when it does not stream, or when it is
//! not a chat or legacy completion (the Responses API reports usage in `response.completed` and
//! may refuse an unknown `stream_options`).

use bytes::Bytes;
use serde_json::Value;

use crate::middleware::ai_json::{Entry, entries, splice};

/// What to do with a request body.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Plan {
    /// Send the body as it is; podgate adds nothing and removes nothing.
    Untouched,
    /// A streaming chat that already asks for usage: send as it is, and nothing is removed from
    /// the answer.
    ClientAsked,
    /// Send this body instead, and remove the usage-only chunk from the answer.
    Rewrite(Bytes),
}

/// What to do with the request body `body`.
pub(super) fn plan(body: &[u8]) -> Plan {
    let Some(entries) = entries(body) else {
        return Plan::Untouched;
    };
    let found = |name: &str| -> Result<Option<&Entry>, ()> {
        let mut same = entries.iter().filter(|entry| entry.key == name);
        let first = same.next();
        if same.next().is_some() {
            return Err(());
        }
        Ok(first)
    };
    let (Ok(stream), Ok(options), Ok(messages), Ok(prompt), Ok(input)) = (
        found("stream"),
        found("stream_options"),
        found("messages"),
        found("prompt"),
        found("input"),
    ) else {
        return Plan::Untouched;
    };
    let text = |entry: &Entry| body.get(entry.value.clone()).unwrap_or_default();
    let present = |entry: Option<&Entry>| entry.is_some_and(|entry| text(entry) != b"null");
    let streams = stream.is_some_and(|entry| text(entry) == b"true");
    if !streams || !(present(messages) || present(prompt)) || present(input) {
        return Plan::Untouched;
    }
    let Some(last) = entries.last() else {
        return Plan::Untouched;
    };
    match options {
        Some(options) if text(options) != b"null" => {
            let Ok(Value::Object(mut object)) = serde_json::from_slice::<Value>(text(options))
            else {
                return Plan::Untouched;
            };
            if object.get("include_usage") == Some(&Value::Bool(true)) {
                return Plan::ClientAsked;
            }
            object.insert("include_usage".to_owned(), Value::Bool(true));
            let Ok(object) = serde_json::to_vec(&Value::Object(object)) else {
                return Plan::Untouched;
            };
            Plan::Rewrite(splice(body, options.value.clone(), &object))
        }
        Some(options) => Plan::Rewrite(splice(
            body,
            options.value.clone(),
            br#"{"include_usage":true}"#,
        )),
        None => Plan::Rewrite(splice(
            body,
            last.value.end..last.value.end,
            br#","stream_options":{"include_usage":true}"#,
        )),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn rewritten(body: &str) -> String {
        match plan(body.as_bytes()) {
            Plan::Rewrite(bytes) => String::from_utf8(bytes.to_vec()).expect("utf-8"),
            other => panic!("expected a rewrite of {body}, got {other:?}"),
        }
    }

    #[test]
    fn ai_rewrite_adds_stream_options_and_keeps_every_other_byte() {
        let body = "{ \"model\" : \"m\",  \"messages\":[{\"role\":\"user\",\"content\":\"hi } , \\\"stream_options\\\"\"}],\n \"temperature\": 1.0e0, \"stream\": true }";
        let out = rewritten(body);
        assert_eq!(
            out,
            "{ \"model\" : \"m\",  \"messages\":[{\"role\":\"user\",\"content\":\"hi } , \\\"stream_options\\\"\"}],\n \"temperature\": 1.0e0, \"stream\": true,\"stream_options\":{\"include_usage\":true} }"
        );
        let parsed: Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["stream_options"]["include_usage"], true);
        assert_eq!(parsed["temperature"], 1.0);
    }

    #[test]
    fn ai_rewrite_forces_include_usage_over_false() {
        let out = rewritten(
            r#"{"stream":true,"messages":[],"stream_options":{"include_usage":false,"continuous_usage_stats":true},"n":2}"#,
        );
        let parsed: Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(
            parsed["stream_options"],
            serde_json::json!({"include_usage": true, "continuous_usage_stats": true})
        );
        assert_eq!(parsed["n"], 2);
        let null = rewritten(r#"{"stream":true,"prompt":"p","stream_options":null}"#);
        assert_eq!(
            null,
            r#"{"stream":true,"prompt":"p","stream_options":{"include_usage":true}}"#
        );
        let empty = rewritten(r#"{"stream":true,"messages":[],"stream_options":{}}"#);
        assert_eq!(
            empty,
            r#"{"stream":true,"messages":[],"stream_options":{"include_usage":true}}"#
        );
    }

    #[test]
    fn ai_rewrite_leaves_a_client_that_asked() {
        let body = br#"{"stream":true,"messages":[],"stream_options":{"include_usage":true}}"#;
        assert_eq!(plan(body), Plan::ClientAsked);
    }

    #[test]
    fn ai_rewrite_skips_the_responses_shape() {
        let body = br#"{"stream":true,"input":"hi","model":"m"}"#;
        assert_eq!(plan(body), Plan::Untouched);
        let both = br#"{"stream":true,"input":"hi","messages":[]}"#;
        assert_eq!(plan(both), Plan::Untouched);
    }

    #[test]
    fn ai_rewrite_skips_a_body_that_does_not_stream() {
        for body in [
            r#"{"messages":[]}"#,
            r#"{"stream":false,"messages":[]}"#,
            r#"{"stream":"true","messages":[]}"#,
            r#"{"stream":null,"messages":[]}"#,
            r#"{"stream":true}"#,
            r#"{"stream":true,"stream_options":5,"messages":[]}"#,
        ] {
            assert_eq!(plan(body.as_bytes()), Plan::Untouched, "{body}");
        }
    }

    #[test]
    fn ai_rewrite_skips_duplicate_keys_and_non_objects() {
        for body in [
            r#"{"stream":true,"stream":false,"messages":[]}"#,
            r#"{"stream":true,"messages":[],"stream_options":{},"stream_options":{}}"#,
            r#"[{"stream":true,"messages":[]}]"#,
            r#"{"stream":true,"messages":[]"#,
            r#""stream""#,
            "",
        ] {
            assert_eq!(plan(body.as_bytes()), Plan::Untouched, "{body}");
        }
    }

    #[test]
    fn ai_rewrite_sees_only_top_level_keys() {
        // A nested `stream_options` or `input` is not the request's own.
        let nested =
            r#"{"messages":[{"input":"x","stream_options":{"include_usage":true}}],"stream":true}"#;
        let out = rewritten(nested);
        assert!(out.ends_with(r#""stream":true,"stream_options":{"include_usage":true}}"#));
        let escaped_key = r#"{"str\u0065am":true,"messages":[]}"#;
        assert!(matches!(plan(escaped_key.as_bytes()), Plan::Rewrite(_)));
    }
}
