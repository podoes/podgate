//! The process's one TLS crypto provider, and the post-quantum policy applied to it.
//!
//! Every rustls configuration the daemon builds takes its provider from [`provider`], so a
//! single place decides which key exchange groups a handshake may use. The provider is aws-lc-rs.
//! rustls offers the hybrid group `X25519MLKEM768` first with it, and the policy `TLS_PQ_MODE`
//! says what happens when the peer cannot take it:
//!
//! - [`PqMode::Off`]: conventional groups only.
//! - [`PqMode::Prefer`]: the hybrid group first, conventional groups after it.
//! - [`PqMode::Require`]: the hybrid group only. A TLS 1.2 suite needs a conventional group, so
//!   a handshake below TLS 1.3 fails as well as one with a peer that lacks the hybrid group.
//!
//! The policy is process-wide and not in the snapshot: the group is chosen before the request
//! names an app. [`install`] runs first in [`crate::run`] and also makes the provider rustls'
//! process default, ahead of Pingora's own `install_default_crypto_provider`, which installs
//! ring when nothing else did. Docs: `docs/ref/crypto.md`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};

use crate::config::ConfigError;

/// What the process does about post-quantum key exchange (`TLS_PQ_MODE`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PqMode {
    /// Conventional key exchange only.
    Off,
    /// The hybrid group first, conventional groups as the fallback.
    #[default]
    Prefer,
    /// The hybrid group on TLS 1.3, or no handshake.
    Require,
}

impl PqMode {
    /// The value of `TLS_PQ_MODE` that selects this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Prefer => "prefer",
            Self::Require => "require",
        }
    }

    /// The mode `raw` names, if it names one.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "prefer" => Some(Self::Prefer),
            "require" => Some(Self::Require),
            _ => None,
        }
    }
}

struct Installed {
    mode: PqMode,
    /// Whether the provider can offer `X25519MLKEM768` at all.
    hybrid: bool,
    provider: Arc<CryptoProvider>,
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();

fn is_hybrid(group: &dyn SupportedKxGroup) -> bool {
    group.name() == NamedGroup::X25519MLKEM768
}

fn is_post_quantum(group: &dyn SupportedKxGroup) -> bool {
    matches!(
        group.name(),
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

fn refuse(reason: &str) -> ConfigError {
    ConfigError {
        var: "TLS_PQ_MODE",
        reason: reason.into(),
    }
}

/// The provider for `mode` and whether it can offer the hybrid group.
fn build(mode: PqMode) -> Result<(CryptoProvider, bool), ConfigError> {
    let mut provider = aws_lc_rs::default_provider();
    let hybrid = provider.kx_groups.iter().any(|group| is_hybrid(*group));
    match mode {
        PqMode::Off => provider.kx_groups.retain(|group| !is_post_quantum(*group)),
        PqMode::Prefer if hybrid => {}
        PqMode::Prefer if cfg!(feature = "fips") => {
            tracing::warn!(
                "TLS_PQ_MODE=prefer: X25519MLKEM768 is not FIPS-approved by this rustls, so \
                 handshakes use conventional key exchange"
            );
        }
        PqMode::Prefer => {
            return Err(refuse(
                "X25519MLKEM768 is not available in the crypto provider of this build",
            ));
        }
        PqMode::Require if hybrid => provider.kx_groups.retain(|group| is_hybrid(*group)),
        PqMode::Require if cfg!(feature = "fips") => {
            return Err(refuse(
                "require is not available in a FIPS build: X25519MLKEM768 is not FIPS-approved \
                 by this rustls",
            ));
        }
        PqMode::Require => {
            return Err(refuse(
                "X25519MLKEM768 is not available in the crypto provider of this build",
            ));
        }
    }
    if cfg!(feature = "fips") && !provider.fips() {
        return Err(refuse(
            "built with the fips feature, but the crypto provider is not in FIPS mode",
        ));
    }
    // The order is ours, not rustls' default (0.23.48 put P-384 ahead of X25519): it is the order
    // of the groups podgate offers as a client.
    provider.kx_groups.sort_by_key(|group| rank(group.name()));
    Ok((provider, hybrid))
}

/// Where a key exchange group goes in the server's preference: the hybrid group first, then
/// X25519, P-256, P-384, and anything else last.
fn rank(group: NamedGroup) -> u8 {
    match group {
        NamedGroup::X25519MLKEM768 => 0,
        NamedGroup::X25519 => 1,
        NamedGroup::secp256r1 => 2,
        NamedGroup::secp384r1 => 3,
        _ => 4,
    }
}

fn group_names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

/// Selects the provider for `mode`, installs it as rustls' process default and keeps it for
/// [`provider`]. Run before any TLS configuration is built; calling it again with the same mode
/// changes nothing.
///
/// # Errors
///
/// [`ConfigError`] naming `TLS_PQ_MODE` when the mode cannot be enforced by this build (the
/// hybrid group is missing, the `fips` feature is on and the provider is not in FIPS mode),
/// when a different mode was installed before, or when another crypto provider became rustls'
/// process default first.
pub fn install(mode: PqMode) -> Result<(), ConfigError> {
    if let Some(installed) = INSTALLED.get() {
        return if installed.mode == mode {
            Ok(())
        } else {
            Err(refuse(&format!(
                "the process already runs with {}",
                installed.mode.as_str()
            )))
        };
    }
    let (provider, hybrid) = build(mode)?;
    let ours = group_names(&provider);
    if let Err(existing) = CryptoProvider::install_default(provider.clone())
        && group_names(&existing) != ours
    {
        return Err(refuse(
            "another crypto provider became rustls' process default before podgate's",
        ));
    }
    let provider = Arc::new(provider);
    if INSTALLED
        .set(Installed {
            mode,
            hybrid,
            provider,
        })
        .is_err()
    {
        return install(mode);
    }
    Ok(())
}

fn installed() -> &'static Installed {
    INSTALLED.get_or_init(|| {
        let (provider, hybrid) = build(PqMode::default()).expect("the default provider builds");
        // Tests and tools that never call `install` still get a process default that is not ring.
        let _ = CryptoProvider::install_default(provider.clone());
        Installed {
            mode: PqMode::default(),
            hybrid,
            provider: Arc::new(provider),
        }
    })
}

/// The process's crypto provider: the one [`install`] selected, or the `prefer` provider when
/// nothing did.
///
/// # Panics
///
/// When nothing was installed and the `fips` feature is on with a provider that is not in FIPS
/// mode, which [`install`] reports as an error instead.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&installed().provider)
}

/// The mode the process runs with.
#[must_use]
pub fn mode() -> PqMode {
    installed().mode
}

/// Whether the provider can offer the hybrid group (`false` only in a FIPS build whose rustls
/// does not approve it).
#[must_use]
pub fn hybrid_available() -> bool {
    installed().hybrid
}

/// Which listener or connection a handshake belongs to, the `path` label of
/// `podgate_tls_handshakes_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Path {
    /// An HTTPS entry point.
    Inbound,
    /// A terminating TCP route.
    L4,
}

/// What a finished handshake used for key exchange, the `group` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Negotiated {
    /// `X25519MLKEM768`: protected against recorded-traffic attacks.
    Hybrid,
    /// A conventional group on TLS 1.3.
    Classical,
    /// TLS 1.2, which has no post-quantum key exchange.
    Tls12,
}

impl Negotiated {
    const ALL: [Self; 3] = [Self::Hybrid, Self::Classical, Self::Tls12];

    const fn label(self) -> &'static str {
        match self {
            Self::Hybrid => "X25519MLKEM768",
            Self::Classical => "classical",
            Self::Tls12 => "tls12",
        }
    }

    /// Classifies a handshake: the negotiated group, and whether it ran over TLS 1.3.
    pub(crate) fn of(group: Option<NamedGroup>, tls13: bool) -> Self {
        match group {
            _ if !tls13 => Self::Tls12,
            Some(NamedGroup::X25519MLKEM768) => Self::Hybrid,
            _ => Self::Classical,
        }
    }
}

impl Path {
    const ALL: [Self; 2] = [Self::Inbound, Self::L4];

    const fn label(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::L4 => "l4",
        }
    }
}

static HANDSHAKES: [[AtomicU64; Negotiated::ALL.len()]; Path::ALL.len()] =
    [const { [const { AtomicU64::new(0) }; Negotiated::ALL.len()] }; Path::ALL.len()];

/// Counts one finished handshake of `path`.
pub(crate) fn record(path: Path, negotiated: Negotiated) {
    HANDSHAKES[path as usize][negotiated as usize].fetch_add(1, Ordering::Relaxed);
}

/// Counts the finished handshake whose state is `tls`.
pub(crate) fn record_handshake(path: Path, tls: &pingora::protocols::tls::TlsRef) {
    let tls13 = tls.version().is_some_and(|version| version.ends_with('3'));
    record(
        path,
        Negotiated::of(tls.key_exchange_group().map(NamedGroup::from), tls13),
    );
}

/// Appends the `podgate_tls_*` families to the metrics exposition `out`.
pub fn render(out: &mut String) {
    // Writing to a `String` cannot fail.
    let _ = write!(
        out,
        "# HELP podgate_tls_pq_mode The process's TLS_PQ_MODE: 1 for the selected mode.\n\
         # TYPE podgate_tls_pq_mode gauge\n"
    );
    for mode in [PqMode::Off, PqMode::Prefer, PqMode::Require] {
        let _ = writeln!(
            out,
            "podgate_tls_pq_mode{{mode=\"{}\"}} {}",
            mode.as_str(),
            u8::from(mode == self::mode())
        );
    }
    let _ = write!(
        out,
        "# HELP podgate_tls_handshakes_total Finished TLS handshakes by what they negotiated: the \
         hybrid group, a conventional group on TLS 1.3, or TLS 1.2 (no post-quantum key exchange).\n\
         # TYPE podgate_tls_handshakes_total counter\n"
    );
    for path in Path::ALL {
        for negotiated in Negotiated::ALL {
            let _ = writeln!(
                out,
                "podgate_tls_handshakes_total{{path=\"{}\",group=\"{}\"}} {}",
                path.label(),
                negotiated.label(),
                HANDSHAKES[path as usize][negotiated as usize].load(Ordering::Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn the_modes_have_stable_names() {
        for mode in [PqMode::Off, PqMode::Prefer, PqMode::Require] {
            assert_eq!(PqMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(PqMode::parse("Prefer"), None);
        assert_eq!(PqMode::default(), PqMode::Prefer);
    }

    #[test]
    fn each_mode_picks_its_groups() {
        let names = |mode| -> Vec<NamedGroup> { group_names(&build(mode).expect("builds").0) };
        let hybrid = NamedGroup::X25519MLKEM768;
        let off = names(PqMode::Off);
        assert!(!off.is_empty() && !off.contains(&hybrid), "{off:?}");
        let prefer = names(PqMode::Prefer);
        assert_eq!(prefer.first(), Some(&hybrid));
        assert!(
            prefer.len() > 1,
            "a conventional fallback follows: {prefer:?}"
        );
        assert_eq!(names(PqMode::Require), [hybrid]);
    }

    #[test]
    fn conventional_groups_keep_podgates_order_whatever_rustls_defaults_to() {
        // rustls 0.23.48 put P-384 ahead of X25519 in its own list; ours does not follow it.
        let conventional = |mode| -> Vec<NamedGroup> {
            let provider = build(mode).expect("builds").0;
            provider
                .kx_groups
                .iter()
                .filter(|group| !is_post_quantum(**group))
                .map(|group| group.name())
                .collect()
        };
        let expected = [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];
        let fips = cfg!(feature = "fips");
        for mode in [PqMode::Off, PqMode::Prefer] {
            let found = conventional(mode);
            let wanted: Vec<_> = expected
                .iter()
                .copied()
                .filter(|group| found.contains(group))
                .collect();
            assert_eq!(found, wanted, "{mode:?}");
            assert!(
                fips || found.first() == Some(&NamedGroup::X25519),
                "{found:?}"
            );
        }
    }

    #[test]
    fn pingoras_installer_cannot_put_ring_in_place_of_the_provider() {
        install(PqMode::Prefer).expect("installs");
        pingora::tls::install_default_crypto_provider();
        let default = CryptoProvider::get_default().expect("a process default");
        assert_eq!(group_names(default), group_names(&provider()));
        assert_eq!(
            install(PqMode::Require).expect_err("another mode").var,
            "TLS_PQ_MODE"
        );
    }

    #[test]
    fn a_handshake_is_classified_by_group_and_version() {
        let hybrid = Some(NamedGroup::X25519MLKEM768);
        assert_eq!(Negotiated::of(hybrid, true), Negotiated::Hybrid);
        assert_eq!(
            Negotiated::of(Some(NamedGroup::X25519), true),
            Negotiated::Classical
        );
        assert_eq!(
            Negotiated::of(Some(NamedGroup::X25519), false),
            Negotiated::Tls12
        );
        assert_eq!(Negotiated::of(None, true), Negotiated::Classical);
    }
}
