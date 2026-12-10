//! Entry points for the fuzz targets in `fuzz/`, one per hand-written parser: each takes
//! arbitrary bytes, calls the parser and drops the result, so a panic or a hang is the only
//! finding. Behind the `fuzzing` feature, which no shipped build turns on.
//!
//! Run one with `scripts/fuzz.sh <target>`.

use std::time::Duration;

/// Runs `future` to completion on a current-thread runtime, for the parsers that read an
/// `AsyncRead`.
pub(crate) fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime builds")
        .block_on(future)
}

/// The PROXY protocol header parser and reader.
pub fn proxy_protocol(data: &[u8]) {
    let _ = crate::entry::proxy_protocol::parse(data);
    let _ = block_on(crate::entry::proxy_protocol::read_header(
        &mut &data[..],
        Duration::from_secs(1),
    ));
}

/// The RESP2 reply reader of the cluster rate limit store.
pub fn resp(data: &[u8]) {
    crate::ratelimit_store::resp::fuzz(data);
}

/// The FastCGI record reader and pair encoder.
pub fn fastcgi(data: &[u8]) {
    crate::service::fastcgi::protocol::fuzz(data);
}

/// The CEL expression parser of the `cel` matcher.
pub fn cel(data: &[u8]) {
    crate::router::matcher::cel::parse::fuzz(data);
}

/// The duplicate-key-refusing JSON parser of the `openapi` middleware.
pub fn strict_json(data: &[u8]) {
    crate::middleware::openapi::strict_json::fuzz(data);
}

/// The gRPC-Web base64 decoder, fed the bytes in two chunks.
pub fn grpc_web(data: &[u8]) {
    let (first, second) = data.split_at(data.len() / 2);
    let mut decoder = crate::middleware::grpc_web::codec::Decoder::default();
    let _ = decoder.push(first);
    let _ = decoder.push(second);
    let _ = decoder.finish();
}

/// The SSE scanner of the `ai_token_limit` middleware.
pub fn sse(data: &[u8]) {
    crate::middleware::ai_token_limit::sse::fuzz(data);
}

/// The JSON token walk of the `content_guard` middleware.
pub fn content_guard_json(data: &[u8]) {
    crate::middleware::content_guard::json::fuzz(data);
}
