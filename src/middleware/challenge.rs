//! The `401` that asks for credentials, shared by the authentication kinds that name their own
//! scheme in `WWW-Authenticate`.

use bytes::Bytes;
use pingora::http::ResponseHeader;

use super::RequestCx;
use crate::error::AppError;

/// Answers the request with `err` (a `401`) and the challenge `www_authenticate`; the body is the
/// error's JSON and says nothing about which check failed.
///
/// # Errors
///
/// Fails when the response cannot be written.
pub(super) async fn refuse(
    cx: &mut RequestCx<'_>,
    err: &AppError,
    www_authenticate: &str,
) -> pingora::Result<()> {
    let body = Bytes::from(err.body().to_string());
    let mut header = ResponseHeader::build(err.status(), Some(5))?;
    header.insert_header("www-authenticate", www_authenticate)?;
    header.insert_header("content-type", "application/json")?;
    header.insert_header("content-length", body.len().to_string())?;
    header.insert_header("cache-control", "no-store")?;
    cx.session
        .write_response_header(Box::new(header), false)
        .await?;
    cx.session.write_response_body(Some(body), true).await
}
