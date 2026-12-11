//! The `waf` middleware: a ModSecurity-compatible web application firewall. Full reference:
//! `docs/ref/mw-waf.md`.
//!
//! ```json
//! { "name": "waf", "type": "waf", "ruleset": "crs", "mode": "block",
//!   "inspect_body": true, "max_body_bytes": 65536 }
//! ```
//!
//! The rules are the operator's (`WAF_RULESETS_FILE`, [`Rulesets`]); the stage names one and
//! only one that lists the app's tenant. A pure Rust engine (`zentinel-modsec`) runs them, so the
//! OWASP Core Rule Set loads as it is written and nothing outside the process is called.
//!
//! - **What the engine sees.** The request line, every header (a value that is not UTF-8 reaches
//!   the engine as the bytes it is), the client address and, with `inspect_body`, the body. A
//!   body is held whole before the upstream is dialled (`buffering::hold_body`), at most
//!   `max_body_bytes`, and reaches the upstream unchanged.
//! - **Where it runs.** Evaluation is CPU-bound and has no bound of its own, so it runs on the
//!   blocking pool of [`super::blocking_pool`] under the WAF's own permits
//!   (`WAF_MAX_CONCURRENT`): a tenant may hold half of them, and a request that finds none within
//!   a second is answered `503`.
//! - **Verdict.** `block` answers a rule's intervention with its status (`403` unless it is
//!   outside `400..=599`) and `{"error":"request blocked"}`. `detect` never blocks and counts
//!   the requests a rule matched. Either way the ids of the rules that matched go to the access
//!   log's `waf_rules` field. Matched data goes nowhere.
//! - **A body that is too large.** `block` answers `413`. `detect` passes a request that
//!   declares a body over the limit, uninspected and counted; a chunked body that grows past the
//!   limit is answered `413` in both modes, because what was read cannot be put back.
//!
//! Responses are not inspected.

pub(crate) mod rulesets;

pub use rulesets::{LoadError, Rulesets};

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use zentinel_modsec::ModSecurity;

use super::blocking_pool::Refused;
use super::buffering::{self, MAX_BUFFERED_REQUEST_BYTES, declared_length};
use super::{CompileCx, Flow, Kind, Named, RequestCx, Stage, state};
use crate::budget::BufferGuard;
use crate::compile::{Invalid, Rejected};
use crate::error::AppError;
use crate::respond;
use crate::table::{CompiledApp, RoutingTable};
use podgate_model::{Declared, Snapshot};

/// The default and the largest `max_body_bytes`: the request replay buffer.
const MAX_BODY: u64 = MAX_BUFFERED_REQUEST_BYTES;

/// Most rule ids one access log line carries.
const MAX_LOGGED_RULES: usize = 32;

/// What the rule engine does with a request a rule matched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Mode {
    /// An intervention answers the request.
    #[default]
    Block,
    /// Nothing is blocked; matches are counted and logged.
    Detect,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Detect => "detect",
        }
    }
}

fn yes() -> bool {
    true
}

/// The configuration of a `waf` middleware.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The rule set to run: a name of `WAF_RULESETS_FILE` that lists this app's tenant.
    ruleset: String,
    /// `block` (the default) or `detect`.
    #[serde(default)]
    mode: Mode,
    /// Hold the request body and give it to the rules. Default `true`.
    #[serde(default = "yes")]
    inspect_body: bool,
    /// The largest body that is inspected, 1 to 65536 (the request replay buffer). Default 65536.
    #[serde(default)]
    max_body_bytes: Option<u64>,
}

fn invalid(message: impl std::fmt::Display) -> Invalid {
    Invalid::new("invalid_middleware", format!("waf: {message}"))
}

/// What a held body costs the tenant: the held copy, the engine's copy and its working space.
fn hold_charge(bytes: u64) -> u64 {
    bytes.saturating_mul(3).saturating_add(16 * 1024)
}

/// Counters that outlive a snapshot push.
#[derive(Debug, Default)]
struct Stats {
    blocked: AtomicU64,
    detected: AtomicU64,
    uninspected: AtomicU64,
}

/// The state of one stage that outlives a snapshot push (see [`state`]).
#[derive(Debug)]
pub(crate) struct Runtime {
    tenant: Box<str>,
    app: Box<str>,
    stats: Stats,
}

/// Keeps the [`Runtime`] of every `waf` across pushes, settled at the swap site.
#[derive(Debug, Default)]
pub(crate) struct Registry(state::Registry<Runtime>);

impl Registry {
    /// See [`state::Registry::settle`].
    pub(crate) fn settle(&self, apps: &mut [CompiledApp]) {
        self.0.settle(apps, |stage| match stage {
            Stage::Waf(waf) => Some((waf.0.fingerprint, &mut waf.0.runtime)),
            _ => None,
        });
    }
}

#[derive(Debug)]
struct Parts {
    ruleset: Box<str>,
    mode: Mode,
    inspect_body: bool,
    max_body: u64,
    /// The operator's rules, set by [`bind`].
    engine: Option<Arc<ModSecurity>>,
    fingerprint: u64,
    runtime: Arc<Runtime>,
}

/// A compiled `waf` middleware.
#[derive(Debug)]
pub struct Waf(Box<Parts>);

/// What a request keeps of its `waf` stage: the charge for the body it holds.
#[derive(Debug, Default)]
pub struct State {
    charge: Option<BufferGuard>,
}

/// What the engine decided.
struct Verdict {
    /// The status of the intervention, when a rule asked to block.
    block: Option<u16>,
    /// Every rule that matched.
    matched: Vec<String>,
}

/// The request as the engine reads it, copied out so evaluation can leave the proxy's task.
struct Input {
    method: Vec<u8>,
    uri: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    client: Option<std::net::IpAddr>,
    body: Option<Bytes>,
}

fn evaluate(engine: &ModSecurity, input: &Input) -> Result<Verdict, zentinel_modsec::Error> {
    let mut tx = engine.new_transaction();
    if let Some(client) = input.client {
        tx.set_client_addr(&client.to_string(), 0);
    }
    tx.process_uri_bytes(&input.uri, &input.method, b"HTTP/1.1")?;
    for (name, value) in &input.headers {
        tx.add_request_header_bytes(name, value)?;
    }
    tx.process_request_headers()?;
    if tx.intervention().is_none() {
        if let Some(body) = &input.body {
            tx.append_request_body(body)?;
        }
        // Phase 2 also runs the rules on the query arguments, so it runs without a body too.
        tx.process_request_body()?;
    }
    Ok(Verdict {
        block: tx.intervention().map(|intervention| intervention.status),
        matched: tx.matched_rules().to_vec(),
    })
}

impl Waf {
    /// Resolves the rule set this stage names against the operator's, and checks the tenant's
    /// budget holds one held body.
    fn bind(
        &mut self,
        app: &podgate_model::App,
        snapshot: &Snapshot,
        rulesets: &Rulesets,
    ) -> Result<(), Invalid> {
        let parts = &mut *self.0;
        let entry = rulesets.get(&parts.ruleset).ok_or_else(|| {
            Invalid::new(
                "unknown_waf_ruleset",
                format!("waf: rule set {:?} is not declared", parts.ruleset),
            )
            .with("ruleset", &*parts.ruleset)
        })?;
        if !entry.allows(&app.tenant) {
            return Err(Invalid::new(
                "waf_ruleset_forbidden",
                format!(
                    "waf: rule set {:?} is not available to tenant {}",
                    parts.ruleset, app.tenant
                ),
            )
            .with("ruleset", &*parts.ruleset)
            .with("tenant", &*app.tenant));
        }
        parts.engine = Some(Arc::clone(entry.engine()));
        if !parts.inspect_body {
            return Ok(());
        }
        let needed = hold_charge(parts.max_body);
        let max_buffer_bytes = snapshot
            .tenants
            .iter()
            .find(|tenant| tenant.id == app.tenant)
            .map_or(u64::MAX, |tenant| tenant.budget.max_buffer_bytes);
        if max_buffer_bytes >= needed {
            return Ok(());
        }
        Err(invalid(format!(
            "tenant {} has max_buffer_bytes {max_buffer_bytes}, below the {needed} bytes one inspected body holds (max_body_bytes {}); lower max_body_bytes or raise the budget",
            app.tenant, parts.max_body,
        ))
        .with("tenant", &*app.tenant)
        .with("needed_bytes", needed)
        .with("max_buffer_bytes", max_buffer_bytes))
    }

    /// Holds the body when there is one to inspect. `Ok(None)`: nothing to give the engine (the
    /// request has no body, or it was too large and `detect` lets it pass).
    async fn body(
        &self,
        cx: &mut RequestCx<'_>,
        state: &mut State,
    ) -> pingora::Result<Result<Option<Bytes>, AppError>> {
        let parts = &*self.0;
        if !parts.inspect_body
            || cx.session.is_upgrade_req()
            || cx.session.req_header().method == Method::CONNECT
            || cx.session.is_body_empty()
        {
            return Ok(Ok(None));
        }
        let declared = declared_length(&cx.session.req_header().headers);
        if declared == Some(0) {
            return Ok(Ok(None));
        }
        if declared.is_some_and(|declared| declared > parts.max_body) {
            return Ok(match parts.mode {
                Mode::Block => Err(AppError::WafBodyTooLarge),
                Mode::Detect => {
                    parts
                        .runtime
                        .stats
                        .uninspected
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(None)
                }
            });
        }
        let Some(tenant) = cx.tenant else {
            return Ok(Err(AppError::WafBusy));
        };
        let Some(charge) = tenant.charge(hold_charge(declared.unwrap_or(parts.max_body))) else {
            return Ok(Err(AppError::WafBusy));
        };
        state.charge = Some(charge);
        match buffering::hold_body(cx.session, cx.body_held, parts.max_body).await? {
            Ok(body) => Ok(Ok(Some(body))),
            Err(AppError::PayloadTooLarge) => {
                parts
                    .runtime
                    .stats
                    .uninspected
                    .fetch_add(1, Ordering::Relaxed);
                Ok(Err(AppError::WafBodyTooLarge))
            }
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Judges the request. The inner `Err` is the refusal to write.
    async fn judge(
        &self,
        cx: &mut RequestCx<'_>,
        state: &mut State,
    ) -> pingora::Result<Result<(), AppError>> {
        let parts = &*self.0;
        let Some(engine) = parts.engine.clone() else {
            // Not bound to the operator's rules: nothing can judge, so the door is shut.
            return Ok(Err(AppError::WafBusy));
        };
        let body = match self.body(cx, state).await? {
            Ok(body) => body,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let request = cx.session.req_header();
        let mut headers: Vec<(Vec<u8>, Vec<u8>)> = request
            .headers
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect();
        if !request.headers.contains_key(http::header::HOST)
            && let Some(authority) = request.uri.authority()
        {
            headers.push((b"host".to_vec(), authority.as_str().as_bytes().to_vec()));
        }
        let input = Input {
            method: request.method.as_str().as_bytes().to_vec(),
            uri: request.raw_path().to_vec(),
            headers,
            client: cx.forwarded.known_client(),
            body,
        };
        let run = match cx.waf_pool.admit(cx.app.tenant(), None, 0).await {
            Ok(run) => run,
            Err(Refused::Busy) => return Ok(Err(AppError::WafBusy)),
            Err(Refused::OverBudget) => return Ok(Err(AppError::WafOverBudget)),
        };
        cx.waf_pool.started();
        let verdict = tokio::task::spawn_blocking(move || {
            let _run = run;
            evaluate(&engine, &input)
        })
        .await;
        let verdict = match verdict {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(err)) => {
                // The engine's messages can quote the request (a header, a body), so only which
                // step failed is logged.
                let step = failed_step(&err);
                tracing::warn!(step, app = cx.app.id(), "the WAF rule engine failed");
                return Ok(match parts.mode {
                    Mode::Block => Err(AppError::Internal(anyhow::anyhow!(
                        "the WAF rule engine failed at {step}"
                    ))),
                    Mode::Detect => {
                        parts
                            .runtime
                            .stats
                            .uninspected
                            .fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                });
            }
            Err(_) => {
                tracing::warn!(app = cx.app.id(), "the WAF evaluation did not finish");
                return Ok(Err(AppError::WafBusy));
            }
        };
        if !verdict.matched.is_empty() {
            *cx.waf_rules = Some(logged(&verdict.matched));
        }
        match (parts.mode, verdict.block) {
            (Mode::Block, Some(status)) => {
                parts.runtime.stats.blocked.fetch_add(1, Ordering::Relaxed);
                Ok(Err(AppError::WafBlocked { status }))
            }
            (Mode::Detect, _) if !verdict.matched.is_empty() => {
                parts.runtime.stats.detected.fetch_add(1, Ordering::Relaxed);
                Ok(Ok(()))
            }
            _ => Ok(Ok(())),
        }
    }
}

/// Which step of the evaluation an engine error came from, in words that quote nothing: the
/// engine's own text holds request bytes.
fn failed_step(err: &zentinel_modsec::Error) -> &'static str {
    use zentinel_modsec::Error;
    match err {
        Error::ProcessUri { .. } => "the request line",
        Error::ProcessRequestHeaders { .. } => "the request headers",
        Error::ProcessRequestBody { .. } => "the request body",
        _ => "the rules",
    }
}

/// The ids, comma separated and capped.
fn logged(ids: &[String]) -> Box<str> {
    let mut out = String::new();
    for (at, id) in ids.iter().take(MAX_LOGGED_RULES).enumerate() {
        if at > 0 {
            out.push(',');
        }
        out.push_str(id);
    }
    out.into()
}

/// What changed for the worse, by the kinds the plan reports.
pub mod kind {
    /// The stage is gone.
    pub const REMOVED: &str = "waf_removed";
    /// A `block` stage became `detect`.
    pub const DETECT_ONLY: &str = "waf_detect_only";
    /// The body is no longer inspected.
    pub const BODY_INSPECTION_OFF: &str = "waf_body_inspection_off";
    /// The stage runs another rule set.
    pub const RULESET_CHANGED: &str = "waf_ruleset_changed";
}

impl Kind for Waf {
    type State = State;

    fn compile(declared: &Declared, cx: &mut CompileCx<'_>) -> Result<Self, Invalid> {
        let config: Config =
            serde_json::from_value(Value::Object(declared.config.clone())).map_err(invalid)?;
        if config.ruleset.is_empty() {
            return Err(invalid("`ruleset` names a rule set"));
        }
        let max_body = config.max_body_bytes.unwrap_or(MAX_BODY);
        if !(1..=MAX_BODY).contains(&max_body) {
            return Err(invalid(format!(
                "`max_body_bytes` is in 1..={MAX_BODY}: a held body travels to the upstream through Pingora's 64 KiB replay buffer"
            )));
        }
        Ok(Self(Box::new(Parts {
            ruleset: config.ruleset.into(),
            mode: config.mode,
            inspect_body: config.inspect_body,
            max_body,
            engine: None,
            fingerprint: state::fingerprint(declared),
            runtime: Arc::new(Runtime {
                tenant: Box::from(&*cx.app.tenant),
                app: Box::from(&*cx.app.id),
                stats: Stats::default(),
            }),
        })))
    }

    async fn request(&self, cx: &mut RequestCx<'_>, state: &mut State) -> pingora::Result<Flow> {
        match self.judge(cx, state).await? {
            Ok(()) => Ok(Flow::Continue),
            Err(err) => {
                *cx.capacity_refusal = err.is_capacity_refusal();
                *cx.reason = Some(err.log_reason());
                respond::write_error(cx.session, &err).await?;
                Ok(Flow::Respond)
            }
        }
    }

    /// Dropping the stage stops inspecting; `detect` stops blocking; a stage that no longer reads
    /// the body, or runs another rule set, inspects less.
    fn posture(&self, new: Option<&Self>) -> Vec<&'static str> {
        let Some(new) = new else {
            return vec![kind::REMOVED];
        };
        let mut kinds = Vec::new();
        if self.0.mode == Mode::Block && new.0.mode == Mode::Detect {
            kinds.push(kind::DETECT_ONLY);
        }
        if self.0.inspect_body && !new.0.inspect_body {
            kinds.push(kind::BODY_INSPECTION_OFF);
        }
        if self.0.ruleset != new.0.ruleset {
            kinds.push(kind::RULESET_CHANGED);
        }
        kinds
    }

    fn describe(&self) -> Value {
        json!({
            "ruleset": &*self.0.ruleset,
            "mode": self.0.mode.name(),
            "inspect_body": self.0.inspect_body,
            "max_body_bytes": self.0.max_body,
        })
    }
}

/// Binds every `waf` middleware of the snapshot (`stages` are the compiled stages of each app, in
/// the snapshot's order): the rule set it names must exist and list the app's tenant, and the
/// tenant's budget must hold one inspected body.
pub(crate) fn bind<'a>(
    snapshot: &Snapshot,
    rulesets: &Rulesets,
    stages: impl Iterator<Item = &'a mut [Named]>,
) -> Vec<Rejected> {
    let mut rejected = Vec::new();
    for (app, stages) in snapshot.apps.iter().zip(stages) {
        for named in stages {
            if let Stage::Waf(waf) = &mut named.stage
                && let Err(invalid) = waf.bind(app, snapshot, rulesets)
            {
                rejected.push(Rejected::new(
                    app,
                    format!("middleware {}", named.name),
                    invalid,
                ));
            }
        }
    }
    rejected
}

/// `podgate_waf_blocked_total`, `podgate_waf_detected_total` and `podgate_waf_uninspected_total`
/// by tenant and app. No rule id or request value is a label, so the series do not grow with
/// traffic.
pub(crate) fn render(live: &RoutingTable) -> String {
    let mut rows: std::collections::BTreeMap<(&str, &str), [u64; 3]> =
        std::collections::BTreeMap::new();
    for app in live.apps() {
        for named in app.stages() {
            let Stage::Waf(waf) = &named.stage else {
                continue;
            };
            let runtime = &waf.0.runtime;
            let row = rows.entry((&*runtime.tenant, &*runtime.app)).or_default();
            for (slot, counter) in row.iter_mut().zip([
                &runtime.stats.blocked,
                &runtime.stats.detected,
                &runtime.stats.uninspected,
            ]) {
                *slot += counter.load(Ordering::Relaxed);
            }
        }
    }
    let mut out = String::new();
    if rows.is_empty() {
        return out;
    }
    for (index, (name, help)) in [
        (
            "podgate_waf_blocked_total",
            "Requests a waf in block mode answered with the status of a rule.",
        ),
        (
            "podgate_waf_detected_total",
            "Requests a waf in detect mode let through that a rule matched.",
        ),
        (
            "podgate_waf_uninspected_total",
            "Requests whose body a waf could not inspect: over max_body_bytes, or the engine failed.",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        // Writing to a `String` cannot fail.
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter");
        for ((tenant, app), row) in &rows {
            let _ = writeln!(
                out,
                "{name}{{tenant=\"{}\",app=\"{}\"}} {}",
                crate::budget::Escaped(tenant),
                crate::budget::Escaped(app),
                row[index]
            );
        }
    }
    out
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_json::json;

    fn engine(rules: &str) -> ModSecurity {
        ModSecurity::from_string(rules).expect("rules")
    }

    fn input(uri: &str) -> Input {
        Input {
            method: b"GET".to_vec(),
            uri: uri.as_bytes().to_vec(),
            headers: vec![(b"host".to_vec(), b"a.test".to_vec())],
            client: Some("203.0.113.7".parse().expect("ip")),
            body: None,
        }
    }

    const RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny,status:401"
SecRule ARGS "@detectSQLi" "id:2,phase:2,deny,status:403"
SecRule REQUEST_HEADERS:User-Agent "@contains probe" "id:3,phase:1,pass"
"#;

    #[test]
    fn the_engine_blocks_by_rule_and_reports_what_matched() {
        let engine = engine(RULES);
        let verdict = evaluate(&engine, &input("/admin/x")).expect("evaluated");
        assert_eq!(verdict.block, Some(401));
        assert_eq!(verdict.matched, ["1"]);
        let clean = evaluate(&engine, &input("/menu?q=select+from+menu")).expect("evaluated");
        assert_eq!(clean.block, None);
        assert!(clean.matched.is_empty());
        let sqli = evaluate(&engine, &input("/?id=1'%20OR%20'1'='1")).expect("evaluated");
        assert_eq!(sqli.block, Some(403));
    }

    #[test]
    fn a_header_that_is_not_utf8_reaches_the_engine() {
        let engine = engine(RULES);
        let mut request = input("/");
        request
            .headers
            .push((b"user-agent".to_vec(), b"probe-\xff\xfe".to_vec()));
        let verdict = evaluate(&engine, &request).expect("evaluated");
        assert_eq!(
            verdict.matched,
            ["3"],
            "a rule that only passes is reported"
        );
        assert_eq!(verdict.block, None);
    }

    #[test]
    fn an_engine_failure_is_logged_by_step_and_never_by_its_text() {
        use zentinel_modsec::Error;
        let quoting = |message: &str| message.to_owned();
        for (err, step) in [
            (
                Error::ProcessUri {
                    message: quoting("GET /?p=SECRET-BYTES"),
                },
                "the request line",
            ),
            (
                Error::ProcessRequestHeaders {
                    message: quoting("x: SECRET-BYTES"),
                },
                "the request headers",
            ),
            (
                Error::ProcessRequestBody {
                    message: quoting("SECRET-BYTES"),
                },
                "the request body",
            ),
        ] {
            assert_eq!(failed_step(&err), step);
            assert!(!failed_step(&err).contains("SECRET"));
        }
        assert_eq!(failed_step(&Error::MissingRuleId), "the rules");
    }

    #[test]
    fn the_ids_in_the_log_are_capped() {
        let ids: Vec<String> = (0..100).map(|id| id.to_string()).collect();
        let shown = logged(&ids);
        assert_eq!(shown.split(',').count(), MAX_LOGGED_RULES);
        assert!(shown.starts_with("0,1,2"));
    }

    fn declared(config: &Value) -> Declared {
        let mut declared = json!({"name": "w", "type": "waf"});
        if let (Some(object), Some(extra)) = (declared.as_object_mut(), config.as_object()) {
            object.extend(extra.clone());
        }
        serde_json::from_value(declared).expect("declared")
    }

    fn compile(config: &Value) -> Result<Waf, Invalid> {
        let app: podgate_model::App = serde_json::from_value(json!({
            "id": "a", "tenant": "t1", "declared_by": "x", "tls": {"mode": "acme"},
            "routers": [], "services": [], "revisions": []
        }))
        .expect("app");
        let mut compiler = crate::wasm::Compiler::default();
        let mut cx = CompileCx {
            app: &app,
            engine: &mut compiler,
            portal: None,
        };
        Waf::compile(&declared(config), &mut cx)
    }

    #[test]
    fn waf_invalid_config_rejected() {
        for config in [
            json!({}),
            json!({"ruleset": ""}),
            json!({"ruleset": "crs", "mode": "learn"}),
            json!({"ruleset": "crs", "max_body_bytes": 0}),
            json!({"ruleset": "crs", "max_body_bytes": 65_537}),
            json!({"ruleset": "crs", "paranoia": 2}),
        ] {
            assert!(compile(&config).is_err(), "{config}");
        }
        let waf = compile(&json!({"ruleset": "crs"})).expect("defaults");
        assert_eq!(
            waf.describe(),
            json!({"ruleset": "crs", "mode": "block", "inspect_body": true, "max_body_bytes": 65_536})
        );
    }

    #[test]
    fn posture_names_what_inspects_less() {
        let strict = compile(&json!({"ruleset": "crs"})).expect("compiled");
        assert_eq!(strict.posture(None), [kind::REMOVED]);
        assert!(
            strict
                .posture(Some(&compile(&json!({"ruleset": "crs"})).expect("same")))
                .is_empty()
        );
        let looser = compile(&json!({"ruleset": "crs", "mode": "detect", "inspect_body": false}))
            .expect("compiled");
        assert_eq!(
            strict.posture(Some(&looser)),
            [kind::DETECT_ONLY, kind::BODY_INSPECTION_OFF]
        );
        let other = compile(&json!({"ruleset": "other"})).expect("compiled");
        assert_eq!(strict.posture(Some(&other)), [kind::RULESET_CHANGED]);
        assert!(
            looser.posture(Some(&strict)).is_empty(),
            "stricter is not a loosening"
        );
    }
}
