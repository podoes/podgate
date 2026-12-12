//! A fake identity provider over plain HTTP: `POST /introspect` (RFC 7662) and `POST /token`
//! (client credentials, RFC 6749). It counts calls, so a test can tell a cache hit from a call,
//! and keeps the last request of each endpoint.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A request the fake received.
#[derive(Clone, Debug, Default)]
pub struct Call {
    /// The head: request line and headers.
    pub head: String,
    /// The body.
    pub body: String,
}

impl Call {
    /// Value of the first header called `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    /// The form field `name` of the body, decoded.
    pub fn field(&self, name: &str) -> Option<String> {
        form_urlencoded::parse(self.body.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }
}

#[derive(Default)]
struct State {
    introspect_calls: AtomicUsize,
    token_calls: AtomicUsize,
    down: AtomicBool,
    /// Milliseconds the token endpoint waits before it answers.
    token_delay_ms: AtomicU64,
    /// Milliseconds the introspection endpoint waits before it answers.
    introspect_delay_ms: AtomicU64,
    /// Token -> the introspection answer for it. A token that is not here is inactive.
    tokens: Mutex<HashMap<String, Value>>,
    /// The `expires_in` the token endpoint answers with; `None` leaves the field out.
    expires_in: Mutex<Option<u64>>,
    /// The `token_type` the token endpoint answers with.
    token_type: Mutex<String>,
    /// When set, the token endpoint only accepts this `client_id:client_secret`.
    client: Mutex<Option<(String, String)>>,
    /// The introspection endpoint answers this status and body instead of the table's.
    introspect_override: Mutex<Option<(u16, String)>>,
    /// The token endpoint answers this status and body instead of a token.
    token_override: Mutex<Option<(u16, String)>>,
    last_introspect: Mutex<Call>,
    last_token: Mutex<Call>,
}

/// The fake.
pub struct Idp {
    /// Where it listens.
    pub addr: SocketAddr,
    state: Arc<State>,
}

impl Idp {
    /// Starts serving on a free loopback port until the test's runtime ends. The token endpoint
    /// answers `tok-1`, `tok-2`, ... with `expires_in` 3600 until a test says otherwise.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let state = Arc::new(State {
            expires_in: Mutex::new(Some(3600)),
            token_type: Mutex::new("Bearer".into()),
            ..State::default()
        });
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&shared)));
            }
        });
        Self { addr, state }
    }

    /// The URL of `path` on this server.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Makes `token` active with `answer` (an object; `active: true` is added).
    pub fn add_token(&self, token: &str, answer: Value) {
        let mut answer = answer;
        answer["active"] = json!(true);
        self.state
            .tokens
            .lock()
            .expect("tokens")
            .insert(token.to_owned(), answer);
    }

    /// Makes the introspection endpoint answer `status` and `body` whatever the token is.
    pub fn override_introspection(&self, status: u16, body: &str) {
        *self.state.introspect_override.lock().expect("override") = Some((status, body.to_owned()));
    }

    /// Makes the introspection endpoint wait `ms` milliseconds before it answers.
    pub fn set_introspect_delay_ms(&self, ms: u64) {
        self.state.introspect_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Makes the token endpoint answer `status` and `body` whatever the client presents.
    pub fn override_token(&self, status: u16, body: &str) {
        *self.state.token_override.lock().expect("override") = Some((status, body.to_owned()));
    }

    /// Sets `expires_in` of the token endpoint's answers (`None`: the field is left out).
    pub fn set_expires_in(&self, seconds: Option<u64>) {
        *self.state.expires_in.lock().expect("expires") = seconds;
    }

    /// Sets the `token_type` of the token endpoint's answers.
    pub fn set_token_type(&self, token_type: &str) {
        *self.state.token_type.lock().expect("type") = token_type.to_owned();
    }

    /// Makes the token endpoint refuse every client but this one (`401 invalid_client`).
    pub fn require_client(&self, id: &str, secret: &str) {
        *self.state.client.lock().expect("client") = Some((id.to_owned(), secret.to_owned()));
    }

    /// Makes the token endpoint wait `ms` milliseconds before it answers.
    pub fn set_token_delay_ms(&self, ms: u64) {
        self.state.token_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// While `down`, both endpoints answer `503`.
    pub fn set_down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
    }

    /// Introspection calls received.
    pub fn introspect_calls(&self) -> usize {
        self.state.introspect_calls.load(Ordering::SeqCst)
    }

    /// Token requests received.
    pub fn token_calls(&self) -> usize {
        self.state.token_calls.load(Ordering::SeqCst)
    }

    /// The newest introspection request.
    pub fn last_introspect(&self) -> Call {
        self.state.last_introspect.lock().expect("last").clone()
    }

    /// The newest token request.
    pub fn last_token(&self) -> Call {
        self.state.last_token.lock().expect("last").clone()
    }
}

fn reply(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn serve(mut stream: TcpStream, state: Arc<State>) {
    let mut seen = Vec::new();
    let mut chunk = [0_u8; 8192];
    let call = loop {
        if let Some(at) = seen.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&seen[..at]).into_owned();
            let length = head
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if seen.len() >= at + 4 + length {
                let body = String::from_utf8_lossy(&seen[at + 4..at + 4 + length]).into_owned();
                break Call { head, body };
            }
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => seen.extend_from_slice(&chunk[..read]),
        }
    };
    let path = call
        .head
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let answer = if state.down.load(Ordering::SeqCst) {
        reply(503, r#"{"error":"down"}"#)
    } else if path == "/introspect" {
        state.introspect_calls.fetch_add(1, Ordering::SeqCst);
        *state.last_introspect.lock().expect("last") = call.clone();
        let delay = state.introspect_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        if let Some((status, body)) = state.introspect_override.lock().expect("override").clone() {
            reply(status, &body)
        } else {
            let found = call
                .field("token")
                .and_then(|token| state.tokens.lock().expect("tokens").get(&token).cloned());
            reply(
                200,
                &found
                    .unwrap_or_else(|| json!({"active": false}))
                    .to_string(),
            )
        }
    } else if path == "/token" {
        let number = state.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let delay = state.token_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        *state.last_token.lock().expect("last") = call.clone();
        let allowed = state.client.lock().expect("client").clone();
        let forced = state.token_override.lock().expect("override").clone();
        if let Some((status, body)) = forced {
            reply(status, &body)
        } else if allowed.is_some_and(|(id, secret)| !presents(&call, &id, &secret)) {
            reply(401, r#"{"error":"invalid_client"}"#)
        } else {
            let mut body = json!({
                "access_token": format!("tok-{number}"),
                "token_type": *state.token_type.lock().expect("type"),
            });
            if let Some(seconds) = *state.expires_in.lock().expect("expires") {
                body["expires_in"] = json!(seconds);
            }
            reply(200, &body.to_string())
        }
    } else {
        reply(404, "{}")
    };
    let _ = stream.write_all(&answer).await;
}

/// Whether `call` authenticates as `id:secret`, by HTTP Basic or in the form.
fn presents(call: &Call, id: &str, secret: &str) -> bool {
    use base64::Engine as _;
    let basic = call
        .header("authorization")
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok());
    basic.as_deref() == Some(&format!("{id}:{secret}"))
        || (call.field("client_id").as_deref() == Some(id)
            && call.field("client_secret").as_deref() == Some(secret))
}
