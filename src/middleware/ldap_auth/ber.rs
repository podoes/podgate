//! A bounded BER codec for the slice of LDAP (RFC 4511) that `ldap_auth` speaks: simple bind,
//! whole-subtree search and unbind, plus the server side of the same three exchanges for tests.
//!
//! Every decoder takes a byte slice and answers `Ok(None)` while the first message is still
//! incomplete, so a caller can read from a socket into one buffer and retry after each read.
//! Nothing here panics on any input. Limits:
//!
//! - A message, header included, is at most [`MAX_MESSAGE`] bytes. The declared length is checked
//!   before any byte of the body is read, so a hostile header never makes the caller wait for, or
//!   allocate, more than that. Over the limit is [`BerError::TooLarge`].
//! - A search filter nests at most [`MAX_DEPTH`] levels, the filter itself counting as level one.
//!   Deeper is [`BerError::TooDeep`] (the wire form) or a [`FilterError`] (the text form).
//! - Indefinite lengths, lengths of more than four bytes, high tag numbers and any structure that
//!   does not match the ASN.1 of RFC 4511 are [`BerError::Malformed`]. Well-formed messages of
//!   another kind (a SASL bind, a search reference, `>=` in a filter) are [`BerError::Unsupported`].
//!
//! Encoders are infallible and do not enforce the limits: a message above [`MAX_MESSAGE`], or a
//! [`Filter`] built by hand nested deeper than [`MAX_DEPTH`] or with an empty `And`/`Or`, is
//! rejected by the decoder on the other end. [`parse_filter`] only produces filters that fit.
//!
//! This file has no `crate::` or `super::` imports, so a test fixture can include it by path.

// Every `Err` of the `Result`-returning functions is one of the documented `BerError` or
// `FilterError` variants above; a section per function would repeat the module doc.
#![allow(clippy::missing_errors_doc)]

use std::fmt;

/// The most bytes one `LDAPMessage` may occupy on the wire, tag and length included.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// The deepest nesting of a search filter, the outermost filter being level one.
pub const MAX_DEPTH: usize = 16;

/// The longest filter text [`parse_filter`] accepts, in bytes.
const MAX_FILTER_TEXT: usize = 4096;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_ENUMERATED: u8 = 0x0a;
const TAG_SEQUENCE: u8 = 0x30;
/// `[0]` after the protocolOp: the optional controls of the message.
const TAG_CONTROLS: u8 = 0xa0;

const OP_BIND_REQUEST: u8 = 0x60;
const OP_BIND_RESPONSE: u8 = 0x61;
const OP_UNBIND_REQUEST: u8 = 0x42;
const OP_SEARCH_REQUEST: u8 = 0x63;
const OP_SEARCH_ENTRY: u8 = 0x64;
const OP_SEARCH_DONE: u8 = 0x65;

/// `[0]` in a `BindRequest`: simple authentication, the password.
const AUTH_SIMPLE: u8 = 0x80;

const FILTER_AND: u8 = 0xa0;
const FILTER_OR: u8 = 0xa1;
const FILTER_NOT: u8 = 0xa2;
const FILTER_EQUAL: u8 = 0xa3;
const FILTER_SUBSTRINGS: u8 = 0xa4;
const FILTER_GREATER_OR_EQUAL: u8 = 0xa5;
const FILTER_LESS_OR_EQUAL: u8 = 0xa6;
const FILTER_PRESENT: u8 = 0x87;
const FILTER_APPROX: u8 = 0xa8;
const FILTER_EXTENSIBLE: u8 = 0xa9;

const SUBSTRING_INITIAL: u8 = 0x80;
const SUBSTRING_ANY: u8 = 0x81;
const SUBSTRING_FINAL: u8 = 0x82;

const LDAP_VERSION: i64 = 3;
const SCOPE_WHOLE_SUBTREE: i64 = 2;
const DEREF_NEVER: i64 = 0;
/// The attribute list that asks for no attributes (RFC 4511 section 4.5.1.8).
const NO_ATTRIBUTES: &[u8] = b"1.1";

/// Why a message could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BerError {
    /// The bytes are not the BER of an `LDAPMessage`.
    Malformed,
    /// The message is longer than [`MAX_MESSAGE`].
    TooLarge,
    /// A filter nests deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A well-formed message this codec does not handle.
    Unsupported,
}

impl fmt::Display for BerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed LDAP message",
            Self::TooLarge => "LDAP message too large",
            Self::TooDeep => "LDAP filter nested too deeply",
            Self::Unsupported => "unsupported LDAP message",
        })
    }
}

impl std::error::Error for BerError {}

/// The `LDAPResult` of a response: the result code and its texts. A referral, if the server sent
/// one, is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapResult {
    /// The resultCode (0 success, 49 invalidCredentials, 50 insufficientAccessRights, ...).
    pub code: u32,
    /// The matchedDN, empty for most servers.
    pub matched_dn: String,
    /// The diagnosticMessage.
    pub message: String,
}

/// What a server sends back, for the three exchanges this client makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// The `BindResponse`.
    Bind {
        /// The id of the request it answers.
        message_id: i32,
        /// Its result.
        result: LdapResult,
    },
    /// One `SearchResultEntry`. Its attributes are skipped, never returned.
    SearchEntry {
        /// The id of the request it answers.
        message_id: i32,
        /// The objectName of the entry.
        dn: String,
    },
    /// The `SearchResultDone` that ends a search.
    SearchDone {
        /// The id of the request it answers.
        message_id: i32,
        /// Its result.
        result: LdapResult,
    },
}

/// What a client sends, for the fake server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// A simple `BindRequest`, `LDAPv3` only.
    Bind {
        /// The message id.
        message_id: i32,
        /// The name to bind as.
        dn: String,
        /// The password, as sent.
        password: Vec<u8>,
    },
    /// A whole-subtree `SearchRequest` that asks for no attributes.
    Search {
        /// The message id.
        message_id: i32,
        /// The baseObject.
        base: String,
        /// The filter.
        filter: Filter,
        /// The sizeLimit, 0 for none.
        size_limit: u32,
    },
    /// The `UnbindRequest`.
    Unbind {
        /// The message id.
        message_id: i32,
    },
}

/// An LDAP search filter (RFC 4511 section 4.5.1), the subset podgate supports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// All of the filters match. The wire form needs at least one.
    And(Vec<Filter>),
    /// Any of the filters matches. The wire form needs at least one.
    Or(Vec<Filter>),
    /// The filter does not match.
    Not(Box<Filter>),
    /// `(attribute=value)`.
    Equal {
        /// The attribute description, as given.
        attribute: String,
        /// The unescaped assertion value.
        value: Vec<u8>,
    },
    /// `(attribute=*)`.
    Present {
        /// The attribute description, as given.
        attribute: String,
    },
    /// `(attribute=initial*any*...*last)`.
    Substring {
        /// The attribute description, as given.
        attribute: String,
        /// The text before the first `*`.
        initial: Option<Vec<u8>>,
        /// The texts between two `*`.
        any: Vec<Vec<u8>>,
        /// The text after the last `*`.
        last: Option<Vec<u8>>,
    },
}

/// Why filter text did not parse: a fixed description of the first problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError(pub &'static str);

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid LDAP filter: {}", self.0)
    }
}

impl std::error::Error for FilterError {}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

/// Appends one TLV: `tag`, the definite length of `body` and `body`.
fn put(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = body.len();
    let [b0, b1, b2, b3] = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    match len {
        0..=0x7f => out.push(b3),
        0x80..=0xff => out.extend([0x81, b3]),
        0x100..=0xffff => out.extend([0x82, b2, b3]),
        0x1_0000..=0xff_ffff => out.extend([0x83, b1, b2, b3]),
        _ => out.extend([0x84, b0, b1, b2, b3]),
    }
    out.extend_from_slice(body);
}

/// Appends an INTEGER or ENUMERATED in the shortest two's complement form.
fn put_int(out: &mut Vec<u8>, tag: u8, value: i64) {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < bytes.len() - 1 {
        if !matches!(
            (bytes[start], bytes[start + 1] & 0x80),
            (0x00, 0x00) | (0xff, 0x80)
        ) {
            break;
        }
        start += 1;
    }
    put(out, tag, &bytes[start..]);
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    put(out, TAG_OCTET_STRING, value);
}

/// Wraps a protocolOp into an `LDAPMessage` with `message_id`.
fn message(message_id: i32, op: u8, body: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(body.len() + 8);
    put_int(&mut inner, TAG_INTEGER, i64::from(message_id));
    put(&mut inner, op, body);
    let mut out = Vec::with_capacity(inner.len() + 5);
    put(&mut out, TAG_SEQUENCE, &inner);
    out
}

fn put_filter(out: &mut Vec<u8>, filter: &Filter) {
    match filter {
        Filter::And(children) | Filter::Or(children) => {
            let mut body = Vec::new();
            for child in children {
                put_filter(&mut body, child);
            }
            let tag = if matches!(filter, Filter::And(_)) {
                FILTER_AND
            } else {
                FILTER_OR
            };
            put(out, tag, &body);
        }
        Filter::Not(child) => {
            let mut body = Vec::new();
            put_filter(&mut body, child);
            put(out, FILTER_NOT, &body);
        }
        Filter::Equal { attribute, value } => {
            let mut body = Vec::with_capacity(attribute.len() + value.len() + 8);
            put_string(&mut body, attribute.as_bytes());
            put_string(&mut body, value);
            put(out, FILTER_EQUAL, &body);
        }
        Filter::Present { attribute } => put(out, FILTER_PRESENT, attribute.as_bytes()),
        Filter::Substring {
            attribute,
            initial,
            any,
            last,
        } => {
            let mut parts = Vec::new();
            if let Some(initial) = initial {
                put(&mut parts, SUBSTRING_INITIAL, initial);
            }
            for part in any {
                put(&mut parts, SUBSTRING_ANY, part);
            }
            if let Some(last) = last {
                put(&mut parts, SUBSTRING_FINAL, last);
            }
            let mut body = Vec::with_capacity(attribute.len() + parts.len() + 8);
            put_string(&mut body, attribute.as_bytes());
            put(&mut body, TAG_SEQUENCE, &parts);
            put(out, FILTER_SUBSTRINGS, &body);
        }
    }
}

/// The body of an `LDAPResult`: resultCode, matchedDN (always empty here) and diagnosticMessage.
fn result_body(code: u32, message: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(message.len() + 12);
    put_int(&mut body, TAG_ENUMERATED, i64::from(code));
    put_string(&mut body, b"");
    put_string(&mut body, message.as_bytes());
    body
}

/// A simple `BindRequest`, `LDAPv3`, as the client sends it.
#[must_use]
pub fn encode_bind_request(message_id: i32, dn: &str, password: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(dn.len() + password.len() + 12);
    put_int(&mut body, TAG_INTEGER, LDAP_VERSION);
    put_string(&mut body, dn.as_bytes());
    put(&mut body, AUTH_SIMPLE, password);
    message(message_id, OP_BIND_REQUEST, &body)
}

/// A `SearchRequest` with base object `base`, scope wholeSubtree, derefAliases neverDerefAliases,
/// timeLimit 0, typesOnly false and the single attribute `1.1` (none wanted).
#[must_use]
pub fn encode_search_request(
    message_id: i32,
    base: &str,
    filter: &Filter,
    size_limit: u32,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(base.len() + 48);
    put_string(&mut body, base.as_bytes());
    put_int(&mut body, TAG_ENUMERATED, SCOPE_WHOLE_SUBTREE);
    put_int(&mut body, TAG_ENUMERATED, DEREF_NEVER);
    put_int(&mut body, TAG_INTEGER, i64::from(size_limit));
    put_int(&mut body, TAG_INTEGER, 0);
    put(&mut body, TAG_BOOLEAN, &[0x00]);
    put_filter(&mut body, filter);
    let mut attributes = Vec::new();
    put_string(&mut attributes, NO_ATTRIBUTES);
    put(&mut body, TAG_SEQUENCE, &attributes);
    message(message_id, OP_SEARCH_REQUEST, &body)
}

/// An `UnbindRequest`.
#[must_use]
pub fn encode_unbind_request(message_id: i32) -> Vec<u8> {
    message(message_id, OP_UNBIND_REQUEST, &[])
}

/// A `BindResponse` with an empty matchedDN.
#[must_use]
pub fn encode_bind_response(message_id: i32, code: u32, message_text: &str) -> Vec<u8> {
    message(
        message_id,
        OP_BIND_RESPONSE,
        &result_body(code, message_text),
    )
}

/// A `SearchResultEntry` for `dn` with an empty attribute list.
#[must_use]
pub fn encode_search_entry(message_id: i32, dn: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(dn.len() + 8);
    put_string(&mut body, dn.as_bytes());
    put(&mut body, TAG_SEQUENCE, &[]);
    message(message_id, OP_SEARCH_ENTRY, &body)
}

/// A `SearchResultDone` with an empty matchedDN.
#[must_use]
pub fn encode_search_done(message_id: i32, code: u32, message_text: &str) -> Vec<u8> {
    message(message_id, OP_SEARCH_DONE, &result_body(code, message_text))
}

// ---------------------------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------------------------

/// Reads one TLV header: `(tag, content length, header length)`, or `None` when `buf` ends
/// inside the header. Only single-byte tags and definite lengths of one to four bytes exist.
fn header(buf: &[u8]) -> Result<Option<(u8, usize, usize)>, BerError> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(BerError::Malformed);
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    if first < 0x80 {
        return Ok(Some((tag, usize::from(first), 2)));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return Err(BerError::Malformed);
    }
    let Some(digits) = buf.get(2..2 + count) else {
        return Ok(None);
    };
    let len = digits.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b));
    let len = usize::try_from(len).map_err(|_| BerError::TooLarge)?;
    Ok(Some((tag, len, 2 + count)))
}

/// Splits the first `LDAPMessage` off `input`: its content and its total size. `None` while the
/// message is incomplete. The size limit applies as soon as the header is known.
fn frame(input: &[u8]) -> Result<Option<(&[u8], usize)>, BerError> {
    if input.first().is_some_and(|&tag| tag != TAG_SEQUENCE) {
        return Err(BerError::Malformed);
    }
    let Some((_, len, head)) = header(input)? else {
        return Ok(None);
    };
    let total = head.checked_add(len).ok_or(BerError::TooLarge)?;
    if total > MAX_MESSAGE {
        return Err(BerError::TooLarge);
    }
    Ok(input.get(head..total).map(|body| (body, total)))
}

/// Decodes a two's complement integer of one to eight bytes.
fn decode_int(bytes: &[u8]) -> Result<i64, BerError> {
    let (Some(&first), true) = (bytes.first(), bytes.len() <= 8) else {
        return Err(BerError::Malformed);
    };
    let sign = if first & 0x80 == 0 { 0 } else { -1 };
    Ok(bytes.iter().fold(sign, |n, &b| (n << 8) | i64::from(b)))
}

/// A cursor over a buffer whose length is already known to be complete: running out of bytes
/// inside it is a malformed message, never a request for more input.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next element's tag and content.
    fn tlv(&mut self) -> Result<(u8, &'a [u8]), BerError> {
        let (tag, len, head) = header(self.rest)?.ok_or(BerError::Malformed)?;
        let end = head.checked_add(len).ok_or(BerError::Malformed)?;
        let body = self.rest.get(head..end).ok_or(BerError::Malformed)?;
        self.rest = self.rest.get(end..).ok_or(BerError::Malformed)?;
        Ok((tag, body))
    }

    /// The content of the next element, which must carry `tag`.
    fn expect(&mut self, tag: u8) -> Result<&'a [u8], BerError> {
        match self.tlv()? {
            (found, body) if found == tag => Ok(body),
            _ => Err(BerError::Malformed),
        }
    }

    fn integer(&mut self) -> Result<i64, BerError> {
        decode_int(self.expect(TAG_INTEGER)?)
    }

    fn enumerated(&mut self) -> Result<i64, BerError> {
        decode_int(self.expect(TAG_ENUMERATED)?)
    }

    fn string(&mut self) -> Result<&'a [u8], BerError> {
        self.expect(TAG_OCTET_STRING)
    }

    fn text(&mut self) -> Result<String, BerError> {
        let bytes = self.string()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| BerError::Malformed)
    }

    /// Succeeds when every element was read.
    const fn finish(&self) -> Result<(), BerError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(BerError::Malformed)
        }
    }

    /// Reads the remaining elements, which must be well formed, and drops them.
    fn skip_rest(&mut self) -> Result<(), BerError> {
        while !self.is_empty() {
            self.tlv()?;
        }
        Ok(())
    }
}

/// An `LDAPMessage` with its protocolOp still undecoded.
struct Envelope<'a> {
    message_id: i32,
    op: u8,
    body: &'a [u8],
    used: usize,
}

/// Frames the first message and splits it into id, protocolOp and (skipped) controls.
fn envelope(input: &[u8]) -> Result<Option<Envelope<'_>>, BerError> {
    let Some((content, used)) = frame(input)? else {
        return Ok(None);
    };
    let mut reader = Reader::new(content);
    let message_id = i32::try_from(reader.integer()?).map_err(|_| BerError::Malformed)?;
    let (op, body) = reader.tlv()?;
    if !reader.is_empty() {
        let (tag, _) = reader.tlv()?;
        if tag != TAG_CONTROLS {
            return Err(BerError::Malformed);
        }
        reader.finish()?;
    }
    Ok(Some(Envelope {
        message_id,
        op,
        body,
        used,
    }))
}

/// Reads an `LDAPResult` and any trailing elements (referral, serverSaslCreds), which are dropped.
fn ldap_result(body: &[u8]) -> Result<LdapResult, BerError> {
    let mut reader = Reader::new(body);
    let code = u32::try_from(reader.enumerated()?).map_err(|_| BerError::Malformed)?;
    let matched_dn = reader.text()?;
    let message = reader.text()?;
    reader.skip_rest()?;
    Ok(LdapResult {
        code,
        matched_dn,
        message,
    })
}

/// Decodes the first complete `LDAPMessage` at the start of `input`: `Ok(None)` when more bytes are
/// needed, `Ok(Some((response, used)))` otherwise, with `used` the bytes the message occupied.
/// Messages that are not a `BindResponse`, `SearchResultEntry` or `SearchResultDone` (a
/// `SearchResultReference`, for one) are `Err(Unsupported)`. A trailing `[0]` controls field of the
/// message is skipped.
pub fn decode_response(input: &[u8]) -> Result<Option<(Response, usize)>, BerError> {
    let Some(Envelope {
        message_id,
        op,
        body,
        used,
    }) = envelope(input)?
    else {
        return Ok(None);
    };
    let response = match op {
        OP_BIND_RESPONSE => Response::Bind {
            message_id,
            result: ldap_result(body)?,
        },
        OP_SEARCH_DONE => Response::SearchDone {
            message_id,
            result: ldap_result(body)?,
        },
        OP_SEARCH_ENTRY => {
            let mut reader = Reader::new(body);
            let dn = reader.text()?;
            reader.expect(TAG_SEQUENCE)?;
            reader.skip_rest()?;
            Response::SearchEntry { message_id, dn }
        }
        _ => return Err(BerError::Unsupported),
    };
    Ok(Some((response, used)))
}

/// Decodes the first complete `LDAPMessage` at the start of `input` as a client request, with the
/// same `Ok(None)` and size rules as [`decode_response`]. Only a simple `LDAPv3` `BindRequest`, a
/// whole-subtree `SearchRequest` and an `UnbindRequest` decode; anything else is `Err(Unsupported)`.
pub fn decode_request(input: &[u8]) -> Result<Option<(Request, usize)>, BerError> {
    let Some(Envelope {
        message_id,
        op,
        body,
        used,
    }) = envelope(input)?
    else {
        return Ok(None);
    };
    let mut reader = Reader::new(body);
    let request = match op {
        OP_BIND_REQUEST => {
            if reader.integer()? != LDAP_VERSION {
                return Err(BerError::Unsupported);
            }
            let dn = reader.text()?;
            let (auth, password) = reader.tlv()?;
            if auth != AUTH_SIMPLE {
                return Err(BerError::Unsupported);
            }
            reader.finish()?;
            Request::Bind {
                message_id,
                dn,
                password: password.to_vec(),
            }
        }
        OP_SEARCH_REQUEST => {
            let base = reader.text()?;
            if reader.enumerated()? != SCOPE_WHOLE_SUBTREE {
                return Err(BerError::Unsupported);
            }
            reader.enumerated()?;
            let size_limit = u32::try_from(reader.integer()?).map_err(|_| BerError::Malformed)?;
            reader.integer()?;
            reader.expect(TAG_BOOLEAN)?;
            let filter = decode_filter(&mut reader, 1)?;
            let mut attributes = Reader::new(reader.expect(TAG_SEQUENCE)?);
            while !attributes.is_empty() {
                attributes.string()?;
            }
            reader.finish()?;
            Request::Search {
                message_id,
                base,
                filter,
                size_limit,
            }
        }
        OP_UNBIND_REQUEST => {
            reader.finish()?;
            Request::Unbind { message_id }
        }
        _ => return Err(BerError::Unsupported),
    };
    Ok(Some((request, used)))
}

/// Reads one filter at nesting `depth` (the outermost filter is 1).
fn decode_filter(reader: &mut Reader<'_>, depth: usize) -> Result<Filter, BerError> {
    if depth > MAX_DEPTH {
        return Err(BerError::TooDeep);
    }
    let (tag, body) = reader.tlv()?;
    match tag {
        FILTER_AND | FILTER_OR => {
            let mut inner = Reader::new(body);
            let mut children = Vec::new();
            while !inner.is_empty() {
                children.push(decode_filter(&mut inner, depth + 1)?);
            }
            if children.is_empty() {
                return Err(BerError::Malformed);
            }
            Ok(if tag == FILTER_AND {
                Filter::And(children)
            } else {
                Filter::Or(children)
            })
        }
        FILTER_NOT => {
            let mut inner = Reader::new(body);
            let child = decode_filter(&mut inner, depth + 1)?;
            inner.finish()?;
            Ok(Filter::Not(Box::new(child)))
        }
        FILTER_EQUAL => {
            let mut inner = Reader::new(body);
            let attribute = inner.text()?;
            let value = inner.string()?.to_vec();
            inner.finish()?;
            Ok(Filter::Equal { attribute, value })
        }
        FILTER_SUBSTRINGS => decode_substrings(body),
        FILTER_PRESENT => {
            let attribute = std::str::from_utf8(body).map_err(|_| BerError::Malformed)?;
            Ok(Filter::Present {
                attribute: attribute.to_owned(),
            })
        }
        FILTER_GREATER_OR_EQUAL | FILTER_LESS_OR_EQUAL | FILTER_APPROX | FILTER_EXTENSIBLE => {
            Err(BerError::Unsupported)
        }
        _ => Err(BerError::Malformed),
    }
}

/// The content of a `[4]` substrings filter: the attribute and the `initial any* final` parts,
/// in that order, at least one of them.
fn decode_substrings(body: &[u8]) -> Result<Filter, BerError> {
    let mut inner = Reader::new(body);
    let attribute = inner.text()?;
    let mut parts = Reader::new(inner.expect(TAG_SEQUENCE)?);
    inner.finish()?;
    let (mut initial, mut any, mut last) = (None, Vec::new(), None);
    let mut first = true;
    while !parts.is_empty() {
        let (tag, value) = parts.tlv()?;
        match tag {
            SUBSTRING_INITIAL if first => initial = Some(value.to_vec()),
            SUBSTRING_ANY if last.is_none() => any.push(value.to_vec()),
            SUBSTRING_FINAL if last.is_none() => last = Some(value.to_vec()),
            _ => return Err(BerError::Malformed),
        }
        first = false;
    }
    if first {
        return Err(BerError::Malformed);
    }
    Ok(Filter::Substring {
        attribute,
        initial,
        any,
        last,
    })
}

// ---------------------------------------------------------------------------------------------
// Filter text (RFC 4515) and escaping
// ---------------------------------------------------------------------------------------------

struct FilterParser<'a> {
    text: &'a [u8],
    pos: usize,
}

impl FilterParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8, error: &'static str) -> Result<(), FilterError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(FilterError(error))
        }
    }

    /// `"(" ( "&" filters / "|" filters / "!" filter / item ) ")"` at nesting `depth`.
    fn filter(&mut self, depth: usize) -> Result<Filter, FilterError> {
        if depth > MAX_DEPTH {
            return Err(FilterError("filter is nested too deeply"));
        }
        self.eat(b'(', "expected '('")?;
        let filter = match self.peek() {
            Some(b'&') => {
                self.pos += 1;
                Filter::And(self.list(depth)?)
            }
            Some(b'|') => {
                self.pos += 1;
                Filter::Or(self.list(depth)?)
            }
            Some(b'!') => {
                self.pos += 1;
                Filter::Not(Box::new(self.filter(depth + 1)?))
            }
            _ => self.item()?,
        };
        self.eat(b')', "expected ')'")?;
        Ok(filter)
    }

    /// One or more filters, back to back.
    fn list(&mut self, depth: usize) -> Result<Vec<Filter>, FilterError> {
        let mut filters = Vec::new();
        while self.peek() == Some(b'(') {
            filters.push(self.filter(depth + 1)?);
        }
        if filters.is_empty() {
            return Err(FilterError("expected a filter after '&' or '|'"));
        }
        Ok(filters)
    }

    /// `attribute "=" value`: equality, presence or substrings.
    fn item(&mut self) -> Result<Filter, FilterError> {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b';' | b'_'))
        {
            self.pos += 1;
        }
        let attribute: String = self.text[start..self.pos]
            .iter()
            .map(|&b| char::from(b))
            .collect();
        match self.peek() {
            Some(b':') => return Err(FilterError("extensible match is not supported")),
            _ if attribute.is_empty() => return Err(FilterError("missing attribute")),
            Some(b'=') => self.pos += 1,
            Some(b'>' | b'<' | b'~') if self.text.get(self.pos + 1) == Some(&b'=') => {
                return Err(FilterError("only '=' comparisons are supported"));
            }
            _ => return Err(FilterError("expected '=' after the attribute")),
        }
        let mut pieces = self.value()?;
        let last = pieces.pop().unwrap_or_default();
        if pieces.is_empty() {
            return Ok(Filter::Equal {
                attribute,
                value: last,
            });
        }
        let first = pieces.remove(0);
        if first.is_empty() && last.is_empty() && pieces.is_empty() {
            return Ok(Filter::Present { attribute });
        }
        if pieces.iter().any(Vec::is_empty) {
            return Err(FilterError("empty substring component"));
        }
        Ok(Filter::Substring {
            attribute,
            initial: Some(first).filter(|v| !v.is_empty()),
            any: pieces,
            last: Some(last).filter(|v| !v.is_empty()),
        })
    }

    /// The value up to the closing `)`, split on unescaped `*` and with `\XX` escapes decoded.
    /// One piece is a plain value, more are the parts around each `*`.
    fn value(&mut self) -> Result<Vec<Vec<u8>>, FilterError> {
        let mut pieces = Vec::new();
        let mut current = Vec::new();
        loop {
            match self.peek() {
                None => return Err(FilterError("unterminated filter")),
                Some(b')') => break,
                Some(b'(') => return Err(FilterError("unescaped '(' in a value")),
                Some(0) => return Err(FilterError("unescaped NUL in a value")),
                Some(b'*') => pieces.push(std::mem::take(&mut current)),
                Some(b'\\') => {
                    let high = self.text.get(self.pos + 1).and_then(|&b| hex_digit(b));
                    let low = self.text.get(self.pos + 2).and_then(|&b| hex_digit(b));
                    let (Some(high), Some(low)) = (high, low) else {
                        return Err(FilterError("bad \\XX escape in a value"));
                    };
                    current.push((high << 4) | low);
                    self.pos += 2;
                }
                Some(byte) => current.push(byte),
            }
            self.pos += 1;
        }
        pieces.push(current);
        Ok(pieces)
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Parses RFC 4515 text such as `(&(uid=alice)(objectClass=person))`. Supports `&`, `|`, `!`,
/// equality, presence `(a=*)`, substrings (`a=in*mid*end`) and `\XX` hex escapes in values. The
/// operators `>=`, `<=`, `~=` and extensible match (`:=`) are errors, as is whitespace between
/// filters. Nesting is bounded by [`MAX_DEPTH`] and the text by 4096 bytes.
#[must_use = "the parse result says whether the text is a filter"]
pub fn parse_filter(text: &str) -> Result<Filter, FilterError> {
    if text.len() > MAX_FILTER_TEXT {
        return Err(FilterError("filter is too long"));
    }
    let mut parser = FilterParser {
        text: text.as_bytes(),
        pos: 0,
    };
    let filter = parser.filter(1)?;
    if parser.pos != text.len() {
        return Err(FilterError("unexpected text after the filter"));
    }
    Ok(filter)
}

fn push_escape(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('\\');
    out.push(char::from(HEX[usize::from(byte >> 4)]));
    out.push(char::from(HEX[usize::from(byte & 0x0f)]));
}

/// RFC 4515 value escaping: `*`, `(`, `)`, `\` and NUL become `\2a`, `\28`, `\29`, `\5c` and
/// `\00`, and every non-ASCII byte becomes `\XX` of its UTF-8 bytes.
#[must_use]
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'*' | b'(' | b')' | b'\\' | 0 | 0x80.. => push_escape(&mut out, byte),
            _ => out.push(char::from(byte)),
        }
    }
    out
}

/// RFC 4514 value escaping for one RDN value: backslash before `"` `+` `,` `;` `<` `>` `\`, a
/// leading `#` or space and a trailing space; NUL becomes `\00`.
#[must_use]
pub fn escape_dn_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let end = value.len();
    for (index, c) in value.char_indices() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '#' if index == 0 => out.push_str("\\#"),
            ' ' if index == 0 || index + 1 == end => out.push_str("\\ "),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod test {
    use super::*;

    fn eq(attribute: &str, value: &str) -> Filter {
        Filter::Equal {
            attribute: attribute.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    fn present(attribute: &str) -> Filter {
        Filter::Present {
            attribute: attribute.into(),
        }
    }

    fn sub(initial: Option<&str>, any: &[&str], last: Option<&str>) -> Filter {
        Filter::Substring {
            attribute: "cn".into(),
            initial: initial.map(|s| s.as_bytes().to_vec()),
            any: any.iter().map(|s| s.as_bytes().to_vec()).collect(),
            last: last.map(|s| s.as_bytes().to_vec()),
        }
    }

    fn complex() -> Filter {
        Filter::And(vec![
            eq("uid", "alice"),
            Filter::Or(vec![
                present("mail"),
                Filter::Not(Box::new(eq("objectClass", "device"))),
            ]),
            sub(Some("in"), &["mid", "dle"], Some("end")),
        ])
    }

    fn nested(levels: usize) -> Filter {
        (1..levels).fold(present("a"), |inner, _| Filter::Not(Box::new(inner)))
    }

    fn requests() -> Vec<(Request, Vec<u8>)> {
        let bind = Request::Bind {
            message_id: 7,
            dn: "uid=zoë,ou=people,dc=example,dc=com".into(),
            password: vec![0, 255, b'p', 0x80],
        };
        let search = Request::Search {
            message_id: 300,
            base: "ou=people,dc=example,dc=com".into(),
            filter: complex(),
            size_limit: 2,
        };
        let unbind = Request::Unbind {
            message_id: i32::MAX,
        };
        let encoded = vec![
            encode_bind_request(
                7,
                "uid=zoë,ou=people,dc=example,dc=com",
                &[0, 255, b'p', 0x80],
            ),
            encode_search_request(300, "ou=people,dc=example,dc=com", &complex(), 2),
            encode_unbind_request(i32::MAX),
        ];
        [bind, search, unbind].into_iter().zip(encoded).collect()
    }

    fn responses() -> Vec<(Response, Vec<u8>)> {
        let result = |code, message: &str| LdapResult {
            code,
            matched_dn: String::new(),
            message: message.into(),
        };
        vec![
            (
                Response::Bind {
                    message_id: 1,
                    result: result(49, "invalid credentials"),
                },
                encode_bind_response(1, 49, "invalid credentials"),
            ),
            (
                Response::SearchEntry {
                    message_id: 2,
                    dn: "uid=alice,ou=people,dc=example,dc=com".into(),
                },
                encode_search_entry(2, "uid=alice,ou=people,dc=example,dc=com"),
            ),
            (
                Response::SearchDone {
                    message_id: 2,
                    result: result(4, ""),
                },
                encode_search_done(2, 4, ""),
            ),
            (
                Response::Bind {
                    message_id: 0,
                    result: result(0, &"x".repeat(300)),
                },
                encode_bind_response(0, 0, &"x".repeat(300)),
            ),
        ]
    }

    /// A small deterministic generator, so the garbage tests need no dependency.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).expect("n fits")).expect("fits")
        }

        fn byte(&mut self) -> u8 {
            u8::try_from(self.next() & 0xff).expect("masked")
        }
    }

    #[test]
    fn anonymous_bind_matches_the_wire_sample() {
        let wire = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
        ];
        assert_eq!(
            decode_request(&wire),
            Ok(Some((
                Request::Bind {
                    message_id: 1,
                    dn: String::new(),
                    password: Vec::new()
                },
                14
            )))
        );
        assert_eq!(encode_bind_request(1, "", b""), wire);
    }

    #[test]
    fn success_bind_response_matches_the_wire_sample() {
        let wire = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(encode_bind_response(1, 0, ""), wire);
        assert_eq!(
            decode_response(&wire),
            Ok(Some((
                Response::Bind {
                    message_id: 1,
                    result: LdapResult {
                        code: 0,
                        matched_dn: String::new(),
                        message: String::new()
                    }
                },
                14
            )))
        );
        assert_eq!(
            encode_unbind_request(2),
            [0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00]
        );
    }

    #[test]
    fn integers_use_the_shortest_form() {
        for (value, expected) in [
            (0, &[0x00][..]),
            (127, &[0x7f]),
            (128, &[0x00, 0x80]),
            (255, &[0x00, 0xff]),
            (256, &[0x01, 0x00]),
            (32768, &[0x00, 0x80, 0x00]),
            (-1, &[0xff]),
            (-128, &[0x80]),
            (-129, &[0xff, 0x7f]),
        ] {
            let mut out = Vec::new();
            put_int(&mut out, TAG_INTEGER, value);
            assert_eq!(&out[2..], expected, "{value}");
            assert_eq!(decode_int(&out[2..]), Ok(value));
        }
        for id in [0, 1, 127, 128, 255, 256, 65535, 65536, i32::MAX] {
            let wire = encode_unbind_request(id);
            assert_eq!(
                decode_request(&wire),
                Ok(Some((Request::Unbind { message_id: id }, wire.len())))
            );
        }
    }

    #[test]
    fn requests_round_trip() {
        for (request, wire) in requests() {
            assert_eq!(decode_request(&wire), Ok(Some((request, wire.len()))));
        }
    }

    #[test]
    fn responses_round_trip() {
        for (response, wire) in responses() {
            assert_eq!(decode_response(&wire), Ok(Some((response, wire.len()))));
        }
    }

    #[test]
    fn only_the_first_message_is_consumed() {
        let first = encode_bind_response(1, 0, "");
        let second = encode_search_done(2, 0, "");
        let both = [first.clone(), second].concat();
        let (response, used) = decode_response(&both).expect("decodes").expect("complete");
        assert_eq!(used, first.len());
        assert!(matches!(response, Response::Bind { message_id: 1, .. }));
    }

    #[test]
    fn every_proper_prefix_needs_more_bytes() {
        let mut wires: Vec<Vec<u8>> = requests().into_iter().map(|(_, w)| w).collect();
        wires.extend(responses().into_iter().map(|(_, w)| w));
        wires.push(encode_search_request(
            1,
            &"b".repeat(200),
            &nested(MAX_DEPTH),
            0,
        ));
        for wire in &wires {
            for cut in 0..wire.len() {
                assert_eq!(
                    decode_request(&wire[..cut]),
                    Ok(None),
                    "request prefix {cut}"
                );
                assert_eq!(
                    decode_response(&wire[..cut]),
                    Ok(None),
                    "response prefix {cut}"
                );
            }
        }
    }

    #[test]
    fn controls_are_skipped_and_anything_else_trailing_is_malformed() {
        let mut content = Vec::new();
        put_int(&mut content, TAG_INTEGER, 5);
        put(&mut content, OP_SEARCH_DONE, &result_body(0, ""));
        let with = |extra: &[u8]| {
            let mut body = content.clone();
            body.extend_from_slice(extra);
            let mut out = Vec::new();
            put(&mut out, TAG_SEQUENCE, &body);
            out
        };
        let mut controls = Vec::new();
        put(&mut controls, TAG_SEQUENCE, &[0x04, 0x03, b'1', b'.', b'2']);
        let mut wire_controls = Vec::new();
        put(&mut wire_controls, TAG_CONTROLS, &controls);
        let wire = with(&wire_controls);
        assert!(matches!(
            decode_response(&wire),
            Ok(Some((Response::SearchDone { message_id: 5, .. }, _)))
        ));
        assert_eq!(
            decode_response(&with(&[0x04, 0x00])),
            Err(BerError::Malformed)
        );
        let twice = [wire_controls.clone(), wire_controls].concat();
        assert_eq!(decode_response(&with(&twice)), Err(BerError::Malformed));
    }

    #[test]
    fn other_message_kinds_are_unsupported() {
        let reference = [
            0x30, 0x0a, 0x02, 0x01, 0x01, 0x73, 0x05, 0x04, 0x03, b'a', b'b', b'c',
        ];
        assert_eq!(decode_response(&reference), Err(BerError::Unsupported));
        assert_eq!(
            decode_response(&encode_unbind_request(1)),
            Err(BerError::Unsupported)
        );
        assert_eq!(
            decode_request(&encode_bind_response(1, 0, "")),
            Err(BerError::Unsupported)
        );
        let sasl = message(
            1,
            OP_BIND_REQUEST,
            &[0x02, 0x01, 0x03, 0x04, 0x00, 0xa3, 0x00],
        );
        assert_eq!(decode_request(&sasl), Err(BerError::Unsupported));
        let v2 = message(
            1,
            OP_BIND_REQUEST,
            &[0x02, 0x01, 0x02, 0x04, 0x00, 0x80, 0x00],
        );
        assert_eq!(decode_request(&v2), Err(BerError::Unsupported));
    }

    #[test]
    fn a_search_that_is_not_whole_subtree_is_unsupported() {
        let mut body = Vec::new();
        put_string(&mut body, b"dc=example");
        put_int(&mut body, TAG_ENUMERATED, 1);
        put_int(&mut body, TAG_ENUMERATED, 0);
        put_int(&mut body, TAG_INTEGER, 0);
        put_int(&mut body, TAG_INTEGER, 0);
        put(&mut body, TAG_BOOLEAN, &[0]);
        put_filter(&mut body, &present("a"));
        put(&mut body, TAG_SEQUENCE, &[]);
        assert_eq!(
            decode_request(&message(1, OP_SEARCH_REQUEST, &body)),
            Err(BerError::Unsupported)
        );
    }

    #[test]
    fn malformed_structures_are_refused() {
        let bad_utf8 = message(
            1,
            OP_BIND_REQUEST,
            &[0x02, 0x01, 0x03, 0x04, 0x01, 0xff, 0x80, 0x00],
        );
        let trailing = message(
            1,
            OP_BIND_REQUEST,
            &[0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00, 0x04, 0x00],
        );
        let unbind_body = message(1, OP_UNBIND_REQUEST, &[0x00]);
        let negative_size = {
            let mut body = Vec::new();
            put_string(&mut body, b"");
            put_int(&mut body, TAG_ENUMERATED, 2);
            put_int(&mut body, TAG_ENUMERATED, 0);
            put_int(&mut body, TAG_INTEGER, -1);
            put_int(&mut body, TAG_INTEGER, 0);
            put(&mut body, TAG_BOOLEAN, &[0]);
            put_filter(&mut body, &present("a"));
            put(&mut body, TAG_SEQUENCE, &[]);
            message(1, OP_SEARCH_REQUEST, &body)
        };
        for wire in [bad_utf8, trailing, unbind_body, negative_size] {
            assert_eq!(decode_request(&wire), Err(BerError::Malformed));
        }
        for wire in [
            &[0x31, 0x00][..],
            &[0x04, 0x00],
            &[0x30, 0x03, 0x02, 0x01, 0x01],
            &[0x30, 0x00],
            &[0x3f, 0x80],
            &[0x30, 0x06, 0x02, 0x05, 0, 0, 0, 0, 1],
        ] {
            assert_eq!(
                decode_response(wire),
                Err(BerError::Malformed),
                "{wire:02x?}"
            );
        }
        let id_too_big = message_raw(&[0x02, 0x05, 0x01, 0, 0, 0, 0]);
        assert_eq!(decode_response(&id_too_big), Err(BerError::Malformed));
    }

    fn message_raw(content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, TAG_SEQUENCE, content);
        out
    }

    #[test]
    fn indefinite_and_long_lengths_are_malformed() {
        assert_eq!(
            decode_response(&[0x30, 0x80, 0x00, 0x00]),
            Err(BerError::Malformed)
        );
        assert_eq!(
            decode_response(&[0x30, 0x85, 0, 0, 0, 0, 1, 0]),
            Err(BerError::Malformed)
        );
        assert_eq!(decode_response(&[0x30, 0xff]), Err(BerError::Malformed));
        let inner_indefinite = message_raw(&[0x02, 0x01, 0x01, 0x61, 0x80, 0x00, 0x00]);
        assert_eq!(decode_response(&inner_indefinite), Err(BerError::Malformed));
    }

    #[test]
    fn size_limit_applies_to_the_header_before_the_body_arrives() {
        assert_eq!(
            decode_response(&[0x30, 0x83, 0x01, 0x00, 0x00]),
            Err(BerError::TooLarge)
        );
        assert_eq!(
            decode_request(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
            Err(BerError::TooLarge)
        );
        assert_eq!(decode_request(&[0x30, 0x82, 0xff, 0xf0]), Ok(None));
        assert_eq!(
            decode_request(&[0x30, 0x83, 0x01, 0x00, 0x00]),
            Err(BerError::TooLarge)
        );
    }

    #[test]
    fn size_limit_is_exact() {
        let size = (0..MAX_MESSAGE)
            .rev()
            .find(|&n| encode_bind_request(1, "", &vec![0; n]).len() <= MAX_MESSAGE)
            .expect("some size fits");
        let fits = encode_bind_request(1, "", &vec![0; size]);
        assert!(fits.len() > MAX_MESSAGE - 4);
        assert!(
            matches!(decode_request(&fits), Ok(Some((Request::Bind { .. }, used))) if used == fits.len())
        );
        let over = encode_bind_request(1, "", &vec![0; size + 1]);
        assert!(over.len() > MAX_MESSAGE);
        assert_eq!(decode_request(&over), Err(BerError::TooLarge));
    }

    #[test]
    fn filter_depth_is_bounded_on_the_wire() {
        let ok = encode_search_request(1, "", &nested(MAX_DEPTH), 0);
        assert!(matches!(decode_request(&ok), Ok(Some(_))));
        let deep = encode_search_request(1, "", &nested(MAX_DEPTH + 1), 0);
        assert_eq!(decode_request(&deep), Err(BerError::TooDeep));
        // Thousands of levels, written without recursion: the decoder stops at the limit.
        let mut filter = vec![0x87, 0x01, b'a'];
        for _ in 0..5000 {
            let mut wrapped = Vec::new();
            put(&mut wrapped, FILTER_NOT, &filter);
            filter = wrapped;
        }
        let mut body = Vec::new();
        put_string(&mut body, b"");
        put_int(&mut body, TAG_ENUMERATED, 2);
        put_int(&mut body, TAG_ENUMERATED, 0);
        put_int(&mut body, TAG_INTEGER, 0);
        put_int(&mut body, TAG_INTEGER, 0);
        put(&mut body, TAG_BOOLEAN, &[0]);
        body.extend_from_slice(&filter);
        put(&mut body, TAG_SEQUENCE, &[]);
        assert_eq!(
            decode_request(&message(1, OP_SEARCH_REQUEST, &body)),
            Err(BerError::TooDeep)
        );
    }

    #[test]
    fn empty_boolean_filters_and_bad_substrings_are_malformed() {
        let search = |filter: &[u8]| {
            let mut body = Vec::new();
            put_string(&mut body, b"");
            put_int(&mut body, TAG_ENUMERATED, 2);
            put_int(&mut body, TAG_ENUMERATED, 0);
            put_int(&mut body, TAG_INTEGER, 0);
            put_int(&mut body, TAG_INTEGER, 0);
            put(&mut body, TAG_BOOLEAN, &[0]);
            body.extend_from_slice(filter);
            put(&mut body, TAG_SEQUENCE, &[]);
            message(1, OP_SEARCH_REQUEST, &body)
        };
        let substrings = |parts: &[(u8, &[u8])]| {
            let mut seq = Vec::new();
            for (tag, value) in parts {
                put(&mut seq, *tag, value);
            }
            let mut body = Vec::new();
            put_string(&mut body, b"cn");
            put(&mut body, TAG_SEQUENCE, &seq);
            let mut out = Vec::new();
            put(&mut out, FILTER_SUBSTRINGS, &body);
            out
        };
        assert_eq!(
            decode_request(&search(&[FILTER_AND, 0])),
            Err(BerError::Malformed)
        );
        assert_eq!(
            decode_request(&search(&[FILTER_OR, 0])),
            Err(BerError::Malformed)
        );
        assert_eq!(
            decode_request(&search(&[0x8a, 0])),
            Err(BerError::Malformed)
        );
        assert_eq!(
            decode_request(&search(&[FILTER_GREATER_OR_EQUAL, 0])),
            Err(BerError::Unsupported)
        );
        assert_eq!(
            decode_request(&search(&[FILTER_EXTENSIBLE, 0])),
            Err(BerError::Unsupported)
        );
        assert_eq!(
            decode_request(&search(&substrings(&[]))),
            Err(BerError::Malformed)
        );
        let (i, a, f) = (SUBSTRING_INITIAL, SUBSTRING_ANY, SUBSTRING_FINAL);
        for parts in [
            vec![(a, &b"x"[..]), (i, b"y")],
            vec![(f, b"x"), (a, b"y")],
            vec![(f, b"x"), (f, b"y")],
            vec![(i, b"x"), (i, b"y")],
        ] {
            assert_eq!(
                decode_request(&search(&substrings(&parts))),
                Err(BerError::Malformed)
            );
        }
        for parts in [
            vec![(i, &b"x"[..])],
            vec![(a, b"x")],
            vec![(f, b"x")],
            vec![(i, b"x"), (a, b"y"), (f, b"z")],
        ] {
            assert!(matches!(
                decode_request(&search(&substrings(&parts))),
                Ok(Some(_))
            ));
        }
    }

    #[test]
    fn filter_text_parses() {
        let cases: Vec<(&str, Filter)> = vec![
            ("(uid=alice)", eq("uid", "alice")),
            (
                "(&(uid=alice)(objectClass=person))",
                Filter::And(vec![eq("uid", "alice"), eq("objectClass", "person")]),
            ),
            (
                "(|(a=1)(b=2)(c=3))",
                Filter::Or(vec![eq("a", "1"), eq("b", "2"), eq("c", "3")]),
            ),
            ("(!(a=1))", Filter::Not(Box::new(eq("a", "1")))),
            ("(&(a=1))", Filter::And(vec![eq("a", "1")])),
            ("(mail=*)", present("mail")),
            ("(cn=)", eq("cn", "")),
            ("(cn=John Smith)", eq("cn", "John Smith")),
            ("(cn=in*mid*end)", sub(Some("in"), &["mid"], Some("end"))),
            ("(cn=a*b*c*d)", sub(Some("a"), &["b", "c"], Some("d"))),
            ("(cn=*x*)", sub(None, &["x"], None)),
            ("(cn=x*)", sub(Some("x"), &[], None)),
            ("(cn=*x)", sub(None, &[], Some("x"))),
            ("(cn=a*b)", sub(Some("a"), &[], Some("b"))),
            ("(cn=a\\2ab\\28\\29\\5c)", eq("cn", "a*b()\\")),
            ("(cn=\\c3\\a9\\C3\\A9)", eq("cn", "éé")),
            ("(cn=é)", eq("cn", "é")),
            ("(cn;lang-en=x)", eq("cn;lang-en", "x")),
            ("(2.5.4.3=x)", eq("2.5.4.3", "x")),
            ("(UID=x)", eq("UID", "x")),
            (
                "(&(|(a=1)(!(b=*)))(c=x*y))",
                Filter::And(vec![
                    Filter::Or(vec![eq("a", "1"), Filter::Not(Box::new(present("b")))]),
                    sub(Some("x"), &[], Some("y")).with_attribute("c"),
                ]),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(parse_filter(text), Ok(expected.clone()), "{text}");
            let wire = encode_search_request(9, "dc=x", &expected, 0);
            let Ok(Some((Request::Search { filter, .. }, _))) = decode_request(&wire) else {
                panic!("{text} does not round trip");
            };
            assert_eq!(filter, expected, "{text}");
        }
    }

    impl Filter {
        fn with_attribute(mut self, name: &str) -> Self {
            if let Self::Substring { attribute, .. } = &mut self {
                *attribute = name.into();
            }
            self
        }
    }

    #[test]
    fn filter_text_errors() {
        for text in [
            "",
            "uid=alice",
            "(uid=alice",
            "(uid=alice))",
            "(uid=alice)(a=b)",
            " (a=b)",
            "(a=b) ",
            "(&(a=b) (c=d))",
            "(& (a=b))",
            "(&)",
            "(|)",
            "(!)",
            "(!(a=b)(c=d))",
            "()",
            "(=x)",
            "(a>=1)",
            "(a<=1)",
            "(a~=1)",
            "(a:=1)",
            "(:dn:=x)",
            "(cn:caseExactMatch:=x)",
            "(a=\\)",
            "(a=\\2)",
            "(a=\\zz)",
            "(a=(b))",
            "(a=b(c)",
            "(a=**)",
            "(a=a**b)",
            "(a b=c)",
            "(a=\0)",
            "(&(a=b)",
        ] {
            assert!(parse_filter(text).is_err(), "{text:?} must not parse");
        }
        assert_eq!(
            parse_filter("(a>=1)"),
            Err(FilterError("only '=' comparisons are supported"))
        );
        assert_eq!(
            parse_filter("(a:=1)"),
            Err(FilterError("extensible match is not supported"))
        );
    }

    #[test]
    fn filter_text_bounds() {
        let wrap =
            |levels: usize| format!("{}(a=*){}", "(!".repeat(levels - 1), ")".repeat(levels - 1));
        assert!(parse_filter(&wrap(MAX_DEPTH)).is_ok());
        assert_eq!(
            parse_filter(&wrap(MAX_DEPTH + 1)),
            Err(FilterError("filter is nested too deeply"))
        );
        let and_wrap = format!("{}(a=*){}", "(&".repeat(MAX_DEPTH), ")".repeat(MAX_DEPTH));
        assert!(parse_filter(&and_wrap).is_err());
        let long_ok = format!("(a={})", "x".repeat(MAX_FILTER_TEXT - 4));
        assert_eq!(long_ok.len(), MAX_FILTER_TEXT);
        assert!(parse_filter(&long_ok).is_ok());
        assert_eq!(
            parse_filter(&format!("(a={})", "x".repeat(MAX_FILTER_TEXT - 3))),
            Err(FilterError("filter is too long"))
        );
    }

    #[test]
    fn escaped_values_parse_back_to_the_original() {
        for value in [
            "*)(uid=*",
            "",
            "plain",
            "a\\b",
            "é",
            "日本",
            "nul\0byte",
            "(x)",
            " lead",
            "a*b*c",
        ] {
            let text = format!("(cn={})", escape_filter_value(value));
            assert_eq!(parse_filter(&text), Ok(eq("cn", value)), "{value:?}");
        }
    }

    #[test]
    fn filter_escaping_table() {
        for (value, escaped) in [
            ("*)(uid=*", "\\2a\\29\\28uid=\\2a"),
            ("a\\b", "a\\5cb"),
            ("a\0b", "a\\00b"),
            ("é", "\\c3\\a9"),
            ("日", "\\e6\\97\\a5"),
            ("plain text-1.2", "plain text-1.2"),
            ("", ""),
            ("*", "\\2a"),
            ("(", "\\28"),
            (")", "\\29"),
        ] {
            assert_eq!(escape_filter_value(value), escaped, "{value:?}");
        }
    }

    #[test]
    fn dn_escaping_table() {
        for (value, escaped) in [
            ("alice", "alice"),
            ("a\"b+c,d;e<f>g\\h", "a\\\"b\\+c\\,d\\;e\\<f\\>g\\\\h"),
            ("#hash", "\\#hash"),
            ("mid#dle", "mid#dle"),
            (" lead", "\\ lead"),
            ("trail ", "trail\\ "),
            (" both ", "\\ both\\ "),
            (" ", "\\ "),
            ("in ner", "in ner"),
            ("nul\0", "nul\\00"),
            ("é=", "é="),
            ("", ""),
            ("alice,ou=admins", "alice\\,ou=admins"),
        ] {
            assert_eq!(escape_dn_value(value), escaped, "{value:?}");
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
        let mut seeds: Vec<Vec<u8>> = requests().into_iter().map(|(_, w)| w).collect();
        seeds.extend(responses().into_iter().map(|(_, w)| w));
        for round in 0..30_000 {
            let input: Vec<u8> = if round % 2 == 0 {
                let mut bytes: Vec<u8> = (0..rng.below(80)).map(|_| rng.byte()).collect();
                if round % 4 == 0 && !bytes.is_empty() {
                    bytes[0] = TAG_SEQUENCE;
                }
                bytes
            } else {
                let mut bytes = seeds[rng.below(seeds.len())].clone();
                for _ in 0..=rng.below(4) {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.byte();
                }
                bytes.truncate(rng.below(bytes.len() + 1));
                bytes
            };
            for result in [
                decode_request(&input).map(|r| r.map(|(_, used)| used)),
                decode_response(&input).map(|r| r.map(|(_, used)| used)),
            ] {
                if let Ok(Some(used)) = result {
                    assert!(used <= input.len() && used <= MAX_MESSAGE);
                }
            }
        }
    }

    #[test]
    fn garbage_filter_text_never_panics() {
        let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
        let alphabet = b"()&|!=*\\ab1:<>~ \x00;.-";
        for _ in 0..30_000 {
            let text: String = (0..rng.below(40))
                .map(|_| char::from(alphabet[rng.below(alphabet.len())]))
                .collect();
            if let Ok(filter) = parse_filter(&text) {
                let wire = encode_search_request(1, "", &filter, 0);
                assert!(
                    matches!(decode_request(&wire), Ok(Some((Request::Search { filter: back, .. }, _))) if back == filter),
                    "{text:?}"
                );
            }
        }
    }
}
