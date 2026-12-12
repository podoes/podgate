//! `TLS_PQ_MODE` through the real binary: which key exchange group an HTTPS handshake negotiates
//! with a client that offers the hybrid group, one that offers only conventional groups and one
//! that speaks only TLS 1.2, in each mode. The L4 terminator and HTTP/3 have their own tests in
//! `l4_tls.rs` and `h3.rs`; `src/crypto.rs` has the unit tests of the provider.

use crate::common;

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Podgate, TestCert, Upstream, app, serving, snapshot};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore};
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
/// The group a conventional TLS 1.3 handshake settles on: the FIPS provider has no X25519.
const CLASSICAL: NamedGroup = if cfg!(feature = "fips") {
    NamedGroup::secp256r1
} else {
    NamedGroup::X25519
};

#[derive(Clone, Copy)]
enum Client {
    /// Offers the hybrid group first, as rustls does by default.
    Hybrid,
    /// Offers X25519, P-256 and P-384 only.
    Classical,
    /// A TLS 1.2 client, with every group it knows.
    Tls12Only,
}

fn client_config(cert: &TestCert, client: Client) -> Arc<ClientConfig> {
    let mut provider = default_provider();
    if matches!(client, Client::Classical) {
        provider.kx_groups.retain(|group| {
            group.name() != HYBRID && group.name() != NamedGroup::secp256r1MLKEM768
        });
    }
    // The server follows the client's order, so the test client states its own instead of taking
    // rustls' default, which put P-384 ahead of X25519 in 0.23.48.
    provider.kx_groups.sort_by_key(|group| match group.name() {
        HYBRID => 0,
        NamedGroup::X25519 => 1,
        NamedGroup::secp256r1 => 2,
        _ => 3,
    });
    let versions: &[&_] = match client {
        Client::Tls12Only => &[&rustls::version::TLS12],
        Client::Hybrid | Client::Classical => &[&rustls::version::TLS12, &rustls::version::TLS13],
    };
    let mut roots = RootCertStore::empty();
    roots.add(cert.der.clone()).expect("trust the certificate");
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// What a finished handshake negotiated.
#[derive(Debug, PartialEq, Eq)]
struct Negotiated {
    group: Option<NamedGroup>,
    version: Option<ProtocolVersion>,
    resumed: bool,
}

async fn handshake(podgate: &Podgate, config: &Arc<ClientConfig>) -> io::Result<Negotiated> {
    let tcp = TcpStream::connect(podgate.tls_addr).await?;
    let name = ServerName::try_from("a.test".to_owned()).expect("server name");
    let mut tls = TlsConnector::from(Arc::clone(config))
        .connect(name, tcp)
        .await?;
    // TLS 1.3 session tickets come after the handshake: a read takes them in, so the next
    // handshake with the same config can resume. The server sends no application data.
    let mut byte = [0_u8; 1];
    drop(tokio::time::timeout(Duration::from_millis(100), tls.read(&mut byte)).await);
    let connection = tls.get_ref().1;
    Ok(Negotiated {
        group: connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        version: connection.protocol_version(),
        resumed: connection.handshake_kind() == Some(HandshakeKind::Resumed),
    })
}

async fn start(mode: &str) -> (Podgate, TestCert, Upstream) {
    let podgate = Podgate::start_with_env(&[("TLS_PQ_MODE", mode)]).await;
    let upstream = Upstream::start("served").await;
    let cert = TestCert::new(&["a.test"]);
    let mut pushed = snapshot(1, &[app("a", &["a.test"], &[serving("r1", upstream.addr)])]);
    pushed["certificates"] = json!([cert.entry(&["a.test"])]);
    let response = podgate.push_snapshot(&pushed).await;
    assert_eq!(response.status, 200, "{response:?}");
    (podgate, cert, upstream)
}

#[tokio::test]
async fn pq_prefer_negotiates_the_hybrid_group_and_falls_back_for_a_classical_client() {
    let (podgate, cert, _upstream) = start("prefer").await;

    let hybrid = handshake(&podgate, &client_config(&cert, Client::Hybrid))
        .await
        .expect("a hybrid client is served");
    assert_eq!(hybrid.group, Some(HYBRID));
    assert_eq!(hybrid.version, Some(ProtocolVersion::TLSv1_3));

    let classical = handshake(&podgate, &client_config(&cert, Client::Classical))
        .await
        .expect("a classical client falls back");
    assert_eq!(classical.group, Some(CLASSICAL));
    assert_eq!(classical.version, Some(ProtocolVersion::TLSv1_3));

    let tls12 = handshake(&podgate, &client_config(&cert, Client::Tls12Only))
        .await
        .expect("TLS 1.2 stays available in prefer");
    assert_eq!(tls12.version, Some(ProtocolVersion::TLSv1_2));

    let response = podgate.https_get("a.test", "a.test", "/", &cert).await;
    assert_eq!(response.status, 200, "{response:?}");
    assert_eq!(response.body, "served");
}

#[tokio::test]
async fn pq_require_serves_only_the_hybrid_group_on_tls_13() {
    let (podgate, cert, _upstream) = start("require").await;

    let hybrid = handshake(&podgate, &client_config(&cert, Client::Hybrid))
        .await
        .expect("a hybrid client is served");
    assert_eq!(hybrid.group, Some(HYBRID));
    assert_eq!(hybrid.version, Some(ProtocolVersion::TLSv1_3));

    for client in [Client::Classical, Client::Tls12Only] {
        let refused = handshake(&podgate, &client_config(&cert, client)).await;
        assert!(
            refused.is_err(),
            "a peer without the hybrid group on TLS 1.3 is refused"
        );
    }

    let response = podgate.https_get("a.test", "a.test", "/", &cert).await;
    assert_eq!(response.status, 200, "{response:?}");
}

#[tokio::test]
async fn pq_require_resumption_cannot_bring_back_a_classical_exchange() {
    let (podgate, cert, _upstream) = start("require").await;
    let config = client_config(&cert, Client::Hybrid);

    let first = handshake(&podgate, &config).await.expect("first handshake");
    assert_eq!(first.group, Some(HYBRID));
    assert!(!first.resumed);
    let mut resumed = 0;
    for attempt in 0..3 {
        let again = handshake(&podgate, &config).await.expect("later handshake");
        assert_eq!(
            again.group,
            Some(HYBRID),
            "attempt {attempt} (resumed: {}) used another group",
            again.resumed
        );
        assert_eq!(again.version, Some(ProtocolVersion::TLSv1_3));
        resumed += usize::from(again.resumed);
    }
    assert!(
        resumed > 0,
        "no later handshake resumed, so resumption went untested"
    );
}

#[tokio::test]
async fn pq_off_keeps_the_conventional_groups() {
    let (podgate, cert, _upstream) = start("off").await;

    let hybrid_client = handshake(&podgate, &client_config(&cert, Client::Hybrid))
        .await
        .expect("served without the hybrid group");
    assert_eq!(hybrid_client.group, Some(CLASSICAL));
    let classical = handshake(&podgate, &client_config(&cert, Client::Classical))
        .await
        .expect("served");
    assert_eq!(classical.group, Some(CLASSICAL));
}

#[tokio::test]
async fn pq_metrics_count_each_negotiated_group_and_name_the_mode() {
    let (podgate, cert, _upstream) = start("prefer").await;
    for client in [
        Client::Hybrid,
        Client::Hybrid,
        Client::Classical,
        Client::Tls12Only,
    ] {
        handshake(&podgate, &client_config(&cert, client))
            .await
            .expect("served");
    }

    // The server counts a handshake in its completion callback, which can run after the client
    // already sees the connection as up: wait for the counts to settle.
    let series = |body: &str, name: &str| -> Option<u64> {
        body.lines().find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix(' ')?
                .trim()
                .parse()
                .ok()
        })
    };
    let wanted = [
        (r#"podgate_tls_pq_mode{mode="prefer"}"#, 1),
        (r#"podgate_tls_pq_mode{mode="require"}"#, 0),
        (
            r#"podgate_tls_handshakes_total{path="inbound",group="X25519MLKEM768"}"#,
            2,
        ),
        (
            r#"podgate_tls_handshakes_total{path="inbound",group="classical"}"#,
            1,
        ),
        (
            r#"podgate_tls_handshakes_total{path="inbound",group="tls12"}"#,
            1,
        ),
    ];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let body = podgate.admin_get("/metrics").await.body;
        let seen: Vec<Option<u64>> = wanted.iter().map(|(name, _)| series(&body, name)).collect();
        if wanted
            .iter()
            .zip(&seen)
            .all(|((_, count), got)| *got == Some(*count))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wanted {wanted:?}, the metrics show {seen:?}:\n{body}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn pq_overview_names_the_mode() {
    let (podgate, _cert, _upstream) = start("require").await;
    let overview = podgate.admin_get("/v1/overview?section=summary").await;
    assert_eq!(overview.status, 200, "{overview:?}");
    assert_eq!(overview.json()["summary"]["tls_pq_mode"], "require");
}
