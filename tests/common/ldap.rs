//! A fake LDAP server for the `ldap_auth` tests: plain LDAP on a loopback port, speaking the
//! BER subset of `ber.rs` (simple bind, whole-subtree search, unbind).
//!
//! The directory is a list of [`Entry`] values. A bind as an entry needs its DN (compared
//! case-insensitively as a whole string) and its password. A search is served only on a
//! connection whose last bind succeeded as an entry, and evaluates the filter against the entry
//! attributes. Two behaviours are deliberate:
//!
//! - A bind with a DN and an empty password answers success, as RFC 4513 section 5.1.2 lets a
//!   server do ("unauthenticated" bind). A test uses it to prove the client refuses such a bind
//!   before it reaches the wire. The connection stays unauthenticated, so a search on it is
//!   refused.
//! - `set_down`, `set_stall` and `set_busy_code` make the server an unreliable one: closed
//!   connections, requests that are never answered, or a result code such as 51 (busy) or 52
//!   (unavailable) for every bind.
//!
//! Everything is bounded: a message is at most `ber::MAX_MESSAGE` bytes, a malformed or oversize
//! request closes its connection, and a silent client is dropped after `IDLE`.

#[path = "../../src/middleware/ldap_auth/ber.rs"]
mod ber;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ber::{
    Filter, Request, decode_request, encode_bind_response, encode_search_done, encode_search_entry,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

/// How long a connection may stay silent before the server drops it.
const IDLE: Duration = Duration::from_secs(30);
/// Bytes asked of the socket per read.
const READ_CHUNK: usize = 4096;

const SUCCESS: u32 = 0;
const SIZE_LIMIT_EXCEEDED: u32 = 4;
const NO_SUCH_OBJECT: u32 = 32;
const INVALID_CREDENTIALS: u32 = 49;
const INSUFFICIENT_ACCESS: u32 = 50;

/// `busy_code` value for "no forced code".
const NO_CODE: u64 = u64::MAX;

/// One directory entry and the password a bind as it needs.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The distinguished name.
    pub dn: String,
    /// Attribute names with their values.
    pub attributes: Vec<(String, Vec<String>)>,
    /// The simple-bind password.
    pub password: String,
}

/// What the server counts and is told to do, shared with every connection task.
struct State {
    entries: Vec<Entry>,
    binds: AtomicUsize,
    searches: AtomicUsize,
    connections: AtomicUsize,
    down: AtomicBool,
    stall: AtomicBool,
    busy_code: AtomicU64,
    last_filter: Mutex<Option<String>>,
}

/// A running fake LDAP server. Dropping it stops it and closes its connections.
pub struct Ldap {
    /// Where it listens, on 127.0.0.1.
    pub addr: SocketAddr,
    state: Arc<State>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Ldap {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Ldap {
    /// Plain LDAP (no TLS) on 127.0.0.1:0. `entries` is the directory.
    ///
    /// # Panics
    /// When the loopback listener cannot be bound.
    pub async fn start(entries: Vec<Entry>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the fake LDAP listener");
        let addr = listener.local_addr().expect("the listener's address");
        let state = Arc::new(State {
            entries,
            binds: AtomicUsize::new(0),
            searches: AtomicUsize::new(0),
            connections: AtomicUsize::new(0),
            down: AtomicBool::new(false),
            stall: AtomicBool::new(false),
            busy_code: AtomicU64::new(NO_CODE),
            last_filter: Mutex::new(None),
        });
        let task = tokio::spawn(accept_loop(listener, Arc::clone(&state)));
        Self { addr, state, task }
    }

    /// The default directory: `uid=alice,ou=people,dc=example,dc=com` (uid `alice`, objectClass
    /// `person`, password `wonderland`), `uid=bob,ou=people,dc=example,dc=com` (password
    /// `builder`) and the service account `cn=svc,dc=example,dc=com` (password `svc-secret`).
    #[must_use]
    pub fn default_directory() -> Vec<Entry> {
        let person = |uid: &str, password: &str| Entry {
            dn: format!("uid={uid},ou=people,dc=example,dc=com"),
            attributes: vec![
                ("uid".into(), vec![uid.into()]),
                ("objectClass".into(), vec!["person".into()]),
            ],
            password: password.into(),
        };
        vec![
            person("alice", "wonderland"),
            person("bob", "builder"),
            Entry {
                dn: "cn=svc,dc=example,dc=com".into(),
                attributes: vec![
                    ("cn".into(), vec!["svc".into()]),
                    ("objectClass".into(), vec!["applicationProcess".into()]),
                ],
                password: "svc-secret".into(),
            },
        ]
    }

    /// `BindRequests` received, on all connections.
    #[must_use]
    pub fn binds(&self) -> usize {
        self.state.binds.load(Ordering::SeqCst)
    }

    /// `SearchRequests` received, on all connections.
    #[must_use]
    pub fn searches(&self) -> usize {
        self.state.searches.load(Ordering::SeqCst)
    }

    /// TCP connections accepted, including those closed at once while the server is down.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// While `down` is true, new connections are accepted and closed at once and existing
    /// connections are closed on their next request: an outage. Requests that arrive then are
    /// not counted.
    pub fn set_down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
    }

    /// While `stall` is true, a connection reads its requests and never answers one: a directory
    /// that accepts and hangs. Requests that arrive then are not counted.
    pub fn set_stall(&self, stall: bool) {
        self.state.stall.store(stall, Ordering::SeqCst);
    }

    /// With `Some(code)`, every bind answers resultCode `code` (51 busy, 52 unavailable, ...)
    /// without looking at the password. `None` restores the normal check.
    pub fn set_busy_code(&self, code: Option<u32>) {
        let raw = code.map_or(NO_CODE, u64::from);
        self.state.busy_code.store(raw, Ordering::SeqCst);
    }

    /// The filter of the last search, rendered back to RFC 4515 text with escaped values.
    #[must_use]
    pub fn last_filter(&self) -> Option<String> {
        self.state
            .last_filter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

async fn accept_loop(listener: TcpListener, state: Arc<State>) {
    // Dropping the set, when the server is dropped and this task aborted, aborts every connection.
    let mut connections = JoinSet::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        state.connections.fetch_add(1, Ordering::SeqCst);
        while connections.try_join_next().is_some() {}
        if state.down.load(Ordering::SeqCst) {
            drop(stream);
            continue;
        }
        connections.spawn(serve(stream, Arc::clone(&state)));
    }
}

/// One connection: frames requests with `decode_request` and answers each in order. Returns,
/// closing the socket, on EOF, an idle timeout, a malformed request, an unbind or an outage.
async fn serve(mut stream: TcpStream, state: Arc<State>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut bound = false;
    loop {
        loop {
            let (request, used) = match decode_request(&buffer) {
                Ok(Some(decoded)) => decoded,
                Ok(None) => break,
                Err(_) => return,
            };
            buffer.drain(..used);
            if state.down.load(Ordering::SeqCst) {
                return;
            }
            if state.stall.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let Some(reply) = answer(&state, &mut bound, request) else {
                return;
            };
            if stream.write_all(&reply).await.is_err() {
                return;
            }
        }
        buffer.reserve(READ_CHUNK);
        match timeout(IDLE, stream.read_buf(&mut buffer)).await {
            Ok(Ok(read)) if read > 0 => {}
            _ => return,
        }
    }
}

/// The bytes to send for one request, or `None` to close the connection. `bound` says whether
/// the connection's last bind succeeded as an entry.
fn answer(state: &State, bound: &mut bool, request: Request) -> Option<Vec<u8>> {
    match request {
        Request::Unbind { .. } => None,
        Request::Bind {
            message_id,
            dn,
            password,
        } => {
            state.binds.fetch_add(1, Ordering::SeqCst);
            let (code, text) = bind(state, bound, &dn, &password);
            Some(encode_bind_response(message_id, code, text))
        }
        Request::Search {
            message_id,
            base,
            filter,
            size_limit,
        } => {
            state.searches.fetch_add(1, Ordering::SeqCst);
            *state
                .last_filter
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(render(&filter));
            Some(search(
                state, *bound, message_id, &base, &filter, size_limit,
            ))
        }
    }
}

/// The result of a bind, updating whether the connection is bound as an entry.
fn bind(state: &State, bound: &mut bool, dn: &str, password: &[u8]) -> (u32, &'static str) {
    *bound = false;
    let forced = state.busy_code.load(Ordering::SeqCst);
    if let Ok(code) = u32::try_from(forced) {
        return (code, "forced by the test");
    }
    if dn.is_empty() {
        return if password.is_empty() {
            (SUCCESS, "")
        } else {
            (INVALID_CREDENTIALS, "invalid credentials")
        };
    }
    if password.is_empty() {
        // The unauthenticated bind: success without checking anything, bound as nobody.
        return (SUCCESS, "");
    }
    let known = state
        .entries
        .iter()
        .any(|entry| entry.dn.eq_ignore_ascii_case(dn) && entry.password.as_bytes() == password);
    if known {
        *bound = true;
        (SUCCESS, "")
    } else {
        (INVALID_CREDENTIALS, "invalid credentials")
    }
}

/// The `SearchResultEntry` messages and the `SearchResultDone` for one search.
fn search(
    state: &State,
    bound: bool,
    message_id: i32,
    base: &str,
    filter: &Filter,
    size_limit: u32,
) -> Vec<u8> {
    if !bound {
        return encode_search_done(message_id, INSUFFICIENT_ACCESS, "bind required");
    }
    let in_scope: Vec<&Entry> = state
        .entries
        .iter()
        .filter(|entry| under(&entry.dn, base))
        .collect();
    if in_scope.is_empty() {
        return encode_search_done(message_id, NO_SUCH_OBJECT, "no such base");
    }
    let matching: Vec<&Entry> = in_scope
        .into_iter()
        .filter(|entry| matches(filter, entry))
        .collect();
    let limit = usize::try_from(size_limit).unwrap_or(usize::MAX);
    let exceeded = limit > 0 && matching.len() > limit;
    let sent = if exceeded { limit } else { matching.len() };
    let mut out = Vec::new();
    for entry in &matching[..sent] {
        out.extend(encode_search_entry(message_id, &entry.dn));
    }
    let (code, text) = if exceeded {
        (SIZE_LIMIT_EXCEEDED, "size limit exceeded")
    } else {
        (SUCCESS, "")
    };
    out.extend(encode_search_done(message_id, code, text));
    out
}

/// Whether `base` is `dn` or a suffix of it that starts at an RDN boundary, ignoring ASCII case.
/// The empty base covers everything.
fn under(dn: &str, base: &str) -> bool {
    let (dn, base) = (dn.to_ascii_lowercase(), base.to_ascii_lowercase());
    match dn.strip_suffix(&base) {
        Some("") => true,
        Some(head) => base.is_empty() || head.ends_with(','),
        None => false,
    }
}

/// The values of every attribute of `entry` called `name`, ignoring ASCII case.
fn values<'a>(entry: &'a Entry, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    entry
        .attributes
        .iter()
        .filter(move |(attribute, _)| attribute.eq_ignore_ascii_case(name))
        .flat_map(|(_, values)| values.iter().map(String::as_bytes))
}

fn matches(filter: &Filter, entry: &Entry) -> bool {
    match filter {
        Filter::And(children) => children.iter().all(|child| matches(child, entry)),
        Filter::Or(children) => children.iter().any(|child| matches(child, entry)),
        Filter::Not(child) => !matches(child, entry),
        Filter::Equal { attribute, value } => {
            values(entry, attribute).any(|candidate| candidate.eq_ignore_ascii_case(value))
        }
        Filter::Present { attribute } => values(entry, attribute).next().is_some(),
        Filter::Substring {
            attribute,
            initial,
            any,
            last,
        } => values(entry, attribute).any(|candidate| {
            substring(
                &candidate.to_ascii_lowercase(),
                initial.as_deref(),
                any,
                last.as_deref(),
            )
        }),
    }
}

/// `value` against `initial*any*...*last`, case-insensitive: the parts must appear in order
/// without overlapping.
fn substring(value: &[u8], initial: Option<&[u8]>, any: &[Vec<u8>], last: Option<&[u8]>) -> bool {
    let lower = |part: &[u8]| part.to_ascii_lowercase();
    let mut start = 0;
    let mut end = value.len();
    if let Some(initial) = initial {
        let initial = lower(initial);
        if !value.starts_with(&initial) {
            return false;
        }
        start = initial.len();
    }
    if let Some(last) = last {
        let last = lower(last);
        if end < start + last.len() || !value.ends_with(&last) {
            return false;
        }
        end -= last.len();
    }
    for part in any {
        let part = lower(part);
        let window = &value[start..end];
        let found = if part.is_empty() {
            Some(0)
        } else {
            window.windows(part.len()).position(|w| w == part)
        };
        let Some(at) = found else {
            return false;
        };
        start += at + part.len();
    }
    true
}

/// RFC 4515 text of a filter, with values escaped: `*`, `(`, `)`, `\`, NUL and every non-ASCII
/// byte as `\XX`.
fn render(filter: &Filter) -> String {
    match filter {
        Filter::And(children) => format!("(&{})", children.iter().map(render).collect::<String>()),
        Filter::Or(children) => format!("(|{})", children.iter().map(render).collect::<String>()),
        Filter::Not(child) => format!("(!{})", render(child)),
        Filter::Equal { attribute, value } => format!("({attribute}={})", escape(value)),
        Filter::Present { attribute } => format!("({attribute}=*)"),
        Filter::Substring {
            attribute,
            initial,
            any,
            last,
        } => {
            let mut text = format!("({attribute}=");
            text.extend(initial.as_deref().map(escape));
            text.push('*');
            for part in any {
                text.push_str(&escape(part));
                text.push('*');
            }
            text.extend(last.as_deref().map(escape));
            text.push(')');
            text
        }
    }
}

fn escape(value: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(value.len());
    for &byte in value {
        match byte {
            b'*' | b'(' | b')' | b'\\' | 0 | 0x80.. => {
                let _ = write!(out, "\\{byte:02x}");
            }
            _ => out.push(char::from(byte)),
        }
    }
    out
}
