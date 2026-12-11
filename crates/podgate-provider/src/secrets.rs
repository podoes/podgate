//! Secret references: a string of an app that names a value in an operator's store, replaced by
//! the value in the merge.
//!
//! ```toml
//! [[secret_store]]
//! name = "vault-main"
//! type = "vault"                          # or "file"
//! address = "https://vault.internal:8200"
//! mount = "secret"                        # a KV v2 mount, the default
//! token_file = "/run/secrets/vault-token"
//! ca_file = "/etc/podgate/vault-ca.pem"   # optional
//! tenants = ["team-7"]                    # the tenants that may reference the store
//! refresh_secs = 300                      # 10 to 86400
//!
//! [[secret_store]]
//! name = "files"
//! type = "file"
//! directory = "/run/podgate-secrets"      # the value of path `p`, key `k`, is the file `p/k`
//! tenants = ["team-7"]
//! ```
//!
//! A reference is a whole JSON string value of the form `secret://<store>/<path>#<key>`. The
//! provider resolves references (the daemon is push-only and never reads a store), so the
//! snapshot that goes over the admin socket holds the value, like `client_secret` does today.
//!
//! - A store the configuration does not name, or one that does not list the app's tenant, drops
//!   the app with `secret_forbidden`. Both cases say the same thing, so a tenant cannot probe
//!   which stores exist.
//! - A value that is not cached yet drops the app with `secret_unavailable` and asks the store's
//!   refresher for it; the push that follows the first answer carries the app.
//! - A refresh that fails keeps the last value. The error is logged without any value.
//! - Nothing here prints a value: not a finding, not a log line, not `print`.
//!
//! Vault is read with `GET /v1/<mount>/data/<path>` and the `X-Vault-Token` of the token file,
//! which is read again on every refresh (a Vault agent may rewrite it). A file store reads
//! through `cap-std`, so a symbolic link cannot lead out of its directory. Both cap the value at
//! 1 MiB and wait at most 10 s.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use http::header::{ACCEPT, CONNECTION, HOST, USER_AGENT};
use http::{HeaderName, HeaderValue, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Empty};
use podgate_model::App;
use rustls_pki_types::ServerName;
use serde::Deserialize;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::config::ConfigError;
use crate::http::{Exchange, send};
use crate::tls_client::{TlsPem, tls_config};
use crate::trust::Problem;

/// The most stores one configuration may declare.
const MAX_STORES: usize = 64;
/// The most tenants one store may list.
const MAX_TENANTS: usize = 1024;
/// The most references one store caches. A tenant cannot grow the cache past it.
const MAX_WANTED: usize = 4096;
/// The longest a value, and a Vault answer, may be.
const MAX_BYTES: usize = 1024 * 1024;
/// How long one fetch may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The shortest and longest `refresh_secs`.
const REFRESH_RANGE: std::ops::RangeInclusive<u64> = 10..=86_400;
/// The default `refresh_secs`.
const DEFAULT_REFRESH_SECS: u64 = 300;
/// The longest part of a reference.
const MAX_PATH: usize = 512;
const MAX_KEY: usize = 128;
/// Findings one app can raise for its references.
const MAX_PROBLEMS: usize = 8;
/// The text every reference starts with.
const SCHEME: &str = "secret://";

// ---- the reference ----------------------------------------------------------------------------

/// `secret://<store>/<path>#<key>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reference {
    /// The store's name.
    pub store: Box<str>,
    /// Where in the store, `a/b/c`.
    pub path: Box<str>,
    /// The entry of the path.
    pub key: Box<str>,
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}#{}", self.store, self.path, self.key)
    }
}

/// Why text that starts like a reference is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Malformed {
    /// There is no `/` between the store and the path.
    NoPath,
    /// There is no `#` before the key.
    NoKey,
    /// The store name is empty, longer than 64 or holds a character outside `a-z 0-9 _ -`.
    Store,
    /// The path is empty, longer than 512, absolute, has an empty, `.` or `..` segment, or holds
    /// a character outside `A-Z a-z 0-9 / _ . -`.
    Path,
    /// The key is empty, longer than 128, is `.` or `..`, or holds a character outside
    /// `A-Z a-z 0-9 _ . -`.
    Key,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPath => "there is no path after the store name",
            Self::NoKey => "there is no `#<key>` after the path",
            Self::Store => "the store name is 1 to 64 of a-z, 0-9, `_` and `-`",
            Self::Path => {
                "the path is 1 to 512 bytes of letters, digits, `/`, `_`, `.` and `-`, with no leading `/`, no empty segment and no `.` or `..` segment"
            }
            Self::Key => "the key is 1 to 128 bytes of letters, digits, `_`, `.` and `-`",
        })
    }
}

fn is_store_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn is_path(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_PATH
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-'))
        && text
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn is_key(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_KEY
        && text != "."
        && text != ".."
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

impl Reference {
    /// `None` when `text` is not meant as a reference (it does not start with `secret://`).
    /// `Some(Err(_))` when it starts like one and is not well formed.
    #[must_use]
    pub fn parse(text: &str) -> Option<Result<Self, Malformed>> {
        let rest = text.strip_prefix(SCHEME)?;
        Some(Self::parse_rest(rest))
    }

    fn parse_rest(rest: &str) -> Result<Self, Malformed> {
        let (location, key) = rest.split_once('#').ok_or(Malformed::NoKey)?;
        let (store, path) = location.split_once('/').ok_or(Malformed::NoPath)?;
        if !is_store_name(store) {
            return Err(Malformed::Store);
        }
        if !is_path(path) {
            return Err(Malformed::Path);
        }
        if !is_key(key) {
            return Err(Malformed::Key);
        }
        Ok(Self {
            store: store.into(),
            path: path.into(),
            key: key.into(),
        })
    }
}

// ---- configuration ----------------------------------------------------------------------------

/// The TLS settings of a Vault client, shared by every fetch of one store. Two are equal when
/// they are the same configuration.
#[derive(Clone)]
pub struct VaultTls(Arc<rustls::ClientConfig>);

impl fmt::Debug for VaultTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultTls")
    }
}

impl PartialEq for VaultTls {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// How a store is read.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum StoreKind {
    /// A Vault KV v2 mount.
    Vault {
        /// The server's host (an IPv6 literal keeps its brackets).
        host: Box<str>,
        /// The server's port.
        port: u16,
        /// TLS for an `https` address.
        tls: Option<VaultTls>,
        /// The mount, like `secret`.
        mount: Box<str>,
        /// The file that holds the token.
        token_file: PathBuf,
    },
    /// A directory of files.
    File {
        /// The directory.
        directory: PathBuf,
    },
}

/// One `[[secret_store]]`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoreSettings {
    /// The name a reference uses.
    pub name: Box<str>,
    /// How it is read.
    pub kind: StoreKind,
    /// The tenants whose apps may reference it.
    pub tenants: BTreeSet<Box<str>>,
    /// How often the cached values are read again.
    pub refresh: Duration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawStore {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    address: Option<String>,
    mount: Option<String>,
    token_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    directory: Option<PathBuf>,
    #[serde(default)]
    tenants: Vec<String>,
    refresh_secs: Option<u64>,
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Validates the `[[secret_store]]` entries. `tenants` are the ids the configuration declares,
/// the default tenant included.
pub(crate) fn parse(
    raw: Vec<RawStore>,
    tenants: &BTreeSet<&str>,
) -> Result<Vec<StoreSettings>, ConfigError> {
    if raw.len() > MAX_STORES {
        return Err(ConfigError::invalid(
            "secret_store",
            format!("at most {MAX_STORES} stores"),
        ));
    }
    let mut seen = BTreeSet::new();
    raw.into_iter()
        .enumerate()
        .map(|(at, store)| one(at, store, tenants, &mut seen))
        .collect()
}

fn one(
    at: usize,
    raw: RawStore,
    known_tenants: &BTreeSet<&str>,
    seen: &mut BTreeSet<String>,
) -> Result<StoreSettings, ConfigError> {
    let field = format!("secret_store[{at}]");
    let bad = |name: &str, reason: String| ConfigError::invalid(format!("{field}.{name}"), reason);
    if !is_store_name(&raw.name) {
        return Err(bad(
            "name",
            format!("{:?} must be 1 to 64 of a-z, 0-9, `_` and `-`", raw.name),
        ));
    }
    if !seen.insert(raw.name.clone()) {
        return Err(bad("name", format!("store {:?} appears twice", raw.name)));
    }
    if raw.tenants.is_empty() || raw.tenants.len() > MAX_TENANTS {
        return Err(bad(
            "tenants",
            format!("must list 1 to {MAX_TENANTS} tenants"),
        ));
    }
    let mut tenants = BTreeSet::new();
    for tenant in &raw.tenants {
        if !known_tenants.contains(tenant.as_str()) {
            return Err(bad(
                "tenants",
                format!("{tenant:?} is not a configured tenant"),
            ));
        }
        tenants.insert(Box::<str>::from(tenant.as_str()));
    }
    let refresh_secs = raw.refresh_secs.unwrap_or(DEFAULT_REFRESH_SECS);
    if !REFRESH_RANGE.contains(&refresh_secs) {
        return Err(bad(
            "refresh_secs",
            format!(
                "must be {} to {}, got {refresh_secs}",
                REFRESH_RANGE.start(),
                REFRESH_RANGE.end()
            ),
        ));
    }
    let only = |name: &str, present: bool, kind: &str| {
        if present {
            Err(bad(name, format!("is only for type = \"{kind}\"")))
        } else {
            Ok(())
        }
    };
    let kind = match raw.kind.as_str() {
        "vault" => {
            only("directory", raw.directory.is_some(), "file")?;
            vault(&raw, &bad)?
        }
        "file" => {
            for (name, present) in [
                ("address", raw.address.is_some()),
                ("mount", raw.mount.is_some()),
                ("token_file", raw.token_file.is_some()),
                ("ca_file", raw.ca_file.is_some()),
            ] {
                only(name, present, "vault")?;
            }
            let directory = raw
                .directory
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or_else(|| bad("directory", "is required for type = \"file\"".into()))?;
            StoreKind::File { directory }
        }
        other => {
            return Err(bad("type", format!("{other:?} is not `vault` or `file`")));
        }
    };
    Ok(StoreSettings {
        name: raw.name.into(),
        kind,
        tenants,
        refresh: Duration::from_secs(refresh_secs),
    })
}

fn vault(
    raw: &RawStore,
    bad: &dyn Fn(&str, String) -> ConfigError,
) -> Result<StoreKind, ConfigError> {
    let address = raw
        .address
        .as_deref()
        .ok_or_else(|| bad("address", "is required for type = \"vault\"".into()))?;
    let uri: Uri = address
        .parse()
        .map_err(|_| bad("address", "is not a URL".into()))?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err(bad("address", "must be an http:// or https:// URL".into())),
    };
    let authority = uri
        .authority()
        .filter(|authority| !authority.as_str().contains('@'))
        .ok_or_else(|| bad("address", "needs a host and carries no credentials".into()))?;
    if uri.query().is_some() || !matches!(uri.path(), "" | "/") {
        return Err(bad(
            "address",
            "is the server only: no path and no query".into(),
        ));
    }
    let host = authority.host();
    if !https && !is_loopback(host) {
        return Err(bad(
            "address",
            "uses http:// away from loopback, which would send the token in clear".into(),
        ));
    }
    let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
    let mount = raw.mount.as_deref().unwrap_or("secret");
    if !is_path(mount) {
        return Err(bad(
            "mount",
            "is 1 to 512 bytes of letters, digits, `/`, `_`, `.` and `-`, no empty segment and no `..`".into(),
        ));
    }
    let token_file = raw
        .token_file
        .clone()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| bad("token_file", "is required for type = \"vault\"".into()))?;
    let tls = if https {
        let ca = raw
            .ca_file
            .as_ref()
            .map(|path| {
                std::fs::read(path)
                    .map_err(|err| bad("ca_file", format!("cannot read {}: {err}", path.display())))
            })
            .transpose()?;
        let mut config = tls_config(TlsPem {
            ca,
            ..TlsPem::default()
        })
        .map_err(|why| bad("ca_file", why))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(VaultTls(Arc::new(config)))
    } else {
        if raw.ca_file.is_some() {
            return Err(bad("ca_file", "is for an https:// address".into()));
        }
        None
    };
    Ok(StoreKind::Vault {
        host: host.into(),
        port,
        tls,
        mount: mount.into(),
        token_file,
    })
}

// ---- the stores at run time -------------------------------------------------------------------

struct Store {
    settings: StoreSettings,
    /// The references to keep fresh.
    wanted: Mutex<BTreeSet<Reference>>,
    /// The last good value of each.
    values: Mutex<BTreeMap<Reference, Arc<str>>>,
    /// Rung when a reference is wanted that has no value.
    wake: Notify,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the cache knows about one reference.
#[derive(Debug)]
enum Lookup {
    Forbidden,
    Missing,
    Found(Arc<str>),
}

/// The stores of a configuration, their cache and the tasks that keep it fresh.
pub struct Secrets {
    stores: BTreeMap<Box<str>, Arc<Store>>,
    changed: watch::Sender<u64>,
    /// The pause between two reads of one store, so a missing value is not asked for in a loop.
    gap: Duration,
    /// Replaces `refresh_secs`, for tests.
    refresh: Option<Duration>,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secrets")
            .field("stores", &self.stores.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// An app after substitution, and the values that were put in it.
pub(crate) struct Resolved {
    pub(crate) app: App,
    pub(crate) values: Vec<Arc<str>>,
}

impl Secrets {
    /// The stores of `settings`. Nothing is read until [`Self::run`] or [`Self::refresh`].
    #[must_use]
    pub fn new(settings: &[StoreSettings]) -> Self {
        Self {
            stores: settings
                .iter()
                .map(|settings| {
                    (
                        settings.name.clone(),
                        Arc::new(Store {
                            settings: settings.clone(),
                            wanted: Mutex::default(),
                            values: Mutex::default(),
                            wake: Notify::new(),
                        }),
                    )
                })
                .collect(),
            changed: watch::channel(0).0,
            gap: Duration::from_secs(1),
            refresh: None,
        }
    }

    /// Sets the pause between two reads of one store (a second by default) and replaces every
    /// store's `refresh_secs`. Tests shorten both; the configuration cannot go below 10 s.
    #[must_use]
    pub fn with_timing(mut self, gap: Duration, refresh: Duration) -> Self {
        self.gap = gap;
        self.refresh = Some(refresh);
        self
    }

    /// Whether no store is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stores.is_empty()
    }

    /// A receiver whose value changes each time a cached value appears or changes.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn lookup(&self, tenant: &str, reference: &Reference) -> Lookup {
        let Some(store) = self.stores.get(&reference.store) else {
            return Lookup::Forbidden;
        };
        if !store.settings.tenants.contains(tenant) {
            return Lookup::Forbidden;
        }
        if let Some(value) = locked(&store.values).get(reference) {
            return Lookup::Found(Arc::clone(value));
        }
        let mut wanted = locked(&store.wanted);
        if wanted.contains(reference) || wanted.len() < MAX_WANTED {
            wanted.insert(reference.clone());
        }
        drop(wanted);
        store.wake.notify_one();
        Lookup::Missing
    }

    /// Whether a reference has been asked for that has no value yet.
    #[must_use]
    pub fn has_missing(&self) -> bool {
        self.stores.values().any(|store| {
            let values = locked(&store.values);
            locked(&store.wanted)
                .iter()
                .any(|reference| !values.contains_key(reference))
        })
    }

    /// `app` with every reference replaced. `Ok(None)`: it holds none. `Err`: what keeps it out
    /// of the snapshot, one problem per reference (at most eight), never a value.
    pub(crate) fn resolve_app(
        &self,
        app: &App,
        tenant: &str,
    ) -> Result<Option<Resolved>, Vec<Problem>> {
        let Ok(mut value) = serde_json::to_value(app) else {
            return Ok(None);
        };
        let mut walk = Walk {
            secrets: self,
            tenant,
            found: 0,
            values: Vec::new(),
            problems: Vec::new(),
        };
        walk.visit(&mut value);
        if walk.found == 0 {
            return Ok(None);
        }
        if !walk.problems.is_empty() {
            return Err(walk.problems);
        }
        // The error of a failed parse can quote the offending string, so it is not shown.
        let app: App = serde_json::from_value(value).map_err(|_| {
            vec![Problem::new(
                "secret_invalid",
                "the app is not valid once its secret references are replaced",
            )]
        })?;
        Ok(Some(Resolved {
            app,
            values: walk.values,
        }))
    }

    /// Reads every wanted reference of every store once. `true` when every one has a value.
    pub async fn refresh(&self) -> bool {
        for store in self.stores.values() {
            Box::pin(refresh_store(store, &self.changed)).await;
        }
        !self.has_missing()
    }

    /// Keeps the cache fresh until the future is dropped: each store is read when a reference
    /// is wanted that has no value, and again every `refresh_secs`.
    pub async fn run(self: Arc<Self>) {
        let mut tasks = JoinSet::new();
        for store in self.stores.values() {
            let store = Arc::clone(store);
            let me = Arc::clone(&self);
            tasks.spawn(async move {
                loop {
                    Box::pin(refresh_store(&store, &me.changed)).await;
                    tokio::time::sleep(me.gap).await;
                    tokio::select! {
                        () = tokio::time::sleep(me.refresh.unwrap_or(store.settings.refresh)) => {}
                        () = store.wake.notified() => {}
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
        std::future::pending::<()>().await;
    }
}

struct Walk<'a> {
    secrets: &'a Secrets,
    tenant: &'a str,
    found: usize,
    values: Vec<Arc<str>>,
    problems: Vec<Problem>,
}

impl Walk<'_> {
    fn problem(&mut self, problem: Problem) {
        if self.problems.len() < MAX_PROBLEMS && !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }

    fn visit(&mut self, value: &mut Value) {
        match value {
            Value::String(text) => {
                let Some(parsed) = Reference::parse(text) else {
                    return;
                };
                self.found += 1;
                let reference = match parsed {
                    Ok(reference) => reference,
                    Err(why) => {
                        self.problem(Problem::new(
                            "secret_invalid",
                            format!("a secret reference is not well formed: {why}"),
                        ));
                        return;
                    }
                };
                match self.secrets.lookup(self.tenant, &reference) {
                    Lookup::Forbidden => self.problem(Problem::new(
                        "secret_forbidden",
                        format!(
                            "secret store {:?} is not available to tenant {:?}",
                            reference.store, self.tenant
                        ),
                    )),
                    Lookup::Missing => self.problem(Problem::new(
                        "secret_unavailable",
                        format!("{reference} has no value yet or could not be read"),
                    )),
                    Lookup::Found(secret) => {
                        *text = secret.to_string();
                        self.values.push(secret);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.visit(item)),
            Value::Object(map) => map.values_mut().for_each(|item| self.visit(item)),
            _ => {}
        }
    }
}

// ---- fetching ---------------------------------------------------------------------------------

/// Why one read failed, in words that hold no value.
type FetchError = String;

async fn refresh_store(store: &Store, changed: &watch::Sender<u64>) {
    let wanted: Vec<Reference> = locked(&store.wanted).iter().cloned().collect();
    if wanted.is_empty() {
        return;
    }
    let name = &store.settings.name;
    let fetched = match &store.settings.kind {
        StoreKind::Vault { .. } => Box::pin(fetch_vault(&store.settings, &wanted)).await,
        StoreKind::File { directory } => fetch_files(directory, &wanted).await,
    };
    let mut any = false;
    {
        let mut values = locked(&store.values);
        for (reference, outcome) in fetched {
            match outcome {
                Ok(value) => {
                    if values.get(&reference).map(|old| &**old) != Some(&*value) {
                        values.insert(reference, value);
                        any = true;
                    }
                }
                Err(why) => {
                    warn!(store = %name, reference = %reference, error = %why, "cannot read a secret; keeping the last value");
                }
            }
        }
    }
    if any {
        debug!(store = %name, "a secret changed");
        changed.send_modify(|count| *count = count.wrapping_add(1));
    }
}

type Fetched = Vec<(Reference, Result<Arc<str>, FetchError>)>;

fn value_of(bytes: Vec<u8>) -> Result<Arc<str>, FetchError> {
    let text = String::from_utf8(bytes).map_err(|_| "the value is not UTF-8".to_owned())?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    if text.is_empty() {
        return Err("the value is empty".to_owned());
    }
    Ok(text.into())
}

async fn fetch_files(directory: &Path, wanted: &[Reference]) -> Fetched {
    let directory = directory.to_owned();
    let wanted = wanted.to_vec();
    let all = tokio::task::spawn_blocking(move || {
        let dir = Dir::open_ambient_dir(&directory, ambient_authority());
        wanted
            .into_iter()
            .map(|reference| {
                let outcome = match &dir {
                    Ok(dir) => read_file(dir, &reference),
                    Err(err) => Err(format!("cannot open the directory: {}", err.kind())),
                };
                (reference, outcome)
            })
            .collect::<Fetched>()
    })
    .await;
    all.unwrap_or_default()
}

fn read_file(dir: &Dir, reference: &Reference) -> Result<Arc<str>, FetchError> {
    let file = dir
        .open(format!("{}/{}", reference.path, reference.key))
        .map_err(|err| format!("cannot open the file: {}", err.kind()))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot read the file: {}", err.kind()))?;
    if bytes.len() > MAX_BYTES {
        return Err("the file is larger than 1 MiB".to_owned());
    }
    value_of(bytes)
}

async fn fetch_vault(settings: &StoreSettings, wanted: &[Reference]) -> Fetched {
    let StoreKind::Vault { token_file, .. } = &settings.kind else {
        return Vec::new();
    };
    let fail_all = |why: FetchError| -> Fetched {
        wanted
            .iter()
            .map(|reference| (reference.clone(), Err(why.clone())))
            .collect()
    };
    let token = match tokio::fs::read(token_file).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_owned(),
        Err(err) => return fail_all(format!("cannot read the token file: {}", err.kind())),
    };
    if token.is_empty() {
        return fail_all("the token file is empty".to_owned());
    }
    let Ok(token) = HeaderValue::from_str(&token).map(|mut header| {
        header.set_sensitive(true);
        header
    }) else {
        return fail_all("the token is not a header value".to_owned());
    };
    let mut paths: BTreeMap<&str, Vec<&Reference>> = BTreeMap::new();
    for reference in wanted {
        paths.entry(&reference.path).or_default().push(reference);
    }
    let mut out = Vec::with_capacity(wanted.len());
    // Set once the server cannot be reached: asking for the other paths would only wait again.
    let mut down: Option<FetchError> = None;
    for (path, references) in paths {
        let answer = match &down {
            Some(why) => Err(Unreachable::No(why.clone())),
            None => {
                tokio::time::timeout(FETCH_TIMEOUT, Box::pin(vault_get(settings, &token, path)))
                    .await
                    .unwrap_or_else(|_| Err(Unreachable::Yes("no answer within 10 s".to_owned())))
            }
        };
        match answer {
            Ok(data) => {
                for reference in references {
                    out.push((reference.clone(), entry(&data, &reference.key)));
                }
            }
            Err(failure) => {
                let why = match failure {
                    Unreachable::Yes(why) => {
                        down = Some(why.clone());
                        why
                    }
                    Unreachable::No(why) => why,
                };
                out.extend(
                    references
                        .into_iter()
                        .map(|r| (r.clone(), Err(why.clone()))),
                );
            }
        }
    }
    out
}

/// A failed Vault call: whether the server could not be reached at all.
enum Unreachable {
    Yes(FetchError),
    No(FetchError),
}

fn entry(data: &serde_json::Map<String, Value>, key: &str) -> Result<Arc<str>, FetchError> {
    match data.get(key) {
        Some(Value::String(text)) => value_of(text.clone().into_bytes()),
        Some(_) => Err("the entry is not a string".to_owned()),
        None => Err("the path has no such key".to_owned()),
    }
}

async fn vault_get(
    settings: &StoreSettings,
    token: &HeaderValue,
    path: &str,
) -> Result<serde_json::Map<String, Value>, Unreachable> {
    let StoreKind::Vault {
        host,
        port,
        tls,
        mount,
        ..
    } = &settings.kind
    else {
        return Err(Unreachable::No("not a Vault store".to_owned()));
    };
    let bare = host.trim_matches(['[', ']']);
    let stream = TcpStream::connect((bare, *port))
        .await
        .map_err(|err| Unreachable::Yes(format!("cannot connect: {}", err.kind())))?;
    let request = Request::get(format!("/v1/{mount}/data/{path}"))
        .header(HOST, format!("{host}:{port}"))
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "podgate-provider")
        .header(CONNECTION, "close")
        .header(HeaderName::from_static("x-vault-token"), token.clone())
        .body(Empty::<Bytes>::new())
        .map_err(|_| Unreachable::No("the path cannot be used in a request".to_owned()))?;
    let exchange = match tls {
        Some(tls) => {
            let name = ServerName::try_from(bare.to_owned())
                .map_err(|_| Unreachable::No("the host is not a TLS server name".to_owned()))?;
            let stream = TlsConnector::from(Arc::clone(&tls.0))
                .connect(name, stream)
                .await
                .map_err(|err| Unreachable::Yes(format!("TLS handshake failed: {err}")))?;
            send(stream, request).await
        }
        None => send(stream, request).await,
    }
    .map_err(Unreachable::Yes)?;
    let Exchange {
        response,
        _driver: _driver_alive,
    } = exchange;
    let status = response.status();
    if status != StatusCode::OK {
        return Err(Unreachable::No(format!(
            "the server answered {}",
            status.as_u16()
        )));
    }
    let mut body = response.into_body();
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| Unreachable::No(format!("the answer broke off: {err}")))?;
        if let Ok(data) = frame.into_data() {
            if bytes.len() + data.len() > MAX_BYTES {
                return Err(Unreachable::No(
                    "the answer is larger than 1 MiB".to_owned(),
                ));
            }
            bytes.extend_from_slice(&data);
        }
    }
    let document: Value = serde_json::from_slice(&bytes).map_err(|err| {
        Unreachable::No(format!(
            "the answer is not JSON (line {}, column {})",
            err.line(),
            err.column()
        ))
    })?;
    match document
        .pointer("/data/data")
        .and_then(Value::as_object)
        .cloned()
    {
        Some(data) => Ok(data),
        None => Err(Unreachable::No(
            "the answer has no `data.data` object (a KV v2 mount answers with one)".to_owned(),
        )),
    }
}
