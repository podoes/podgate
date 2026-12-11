//! What it costs to push a snapshot of ten thousand apps. A measurement, not a check: it asserts
//! only that every push is accepted, and prints the numbers that `docs/benchmarks.md` records.
//!
//! Run it in release mode, alone: `cargo nextest run --release --test integration --run-ignored
//! only --no-capture -E 'test(/^compile_scale::/)'`.

use crate::common;

use std::time::{Duration, Instant};

use common::heads::HeadUpstream;
use common::{Podgate, app, serving, with_middleware};
use serde_json::{Value, json};

const APPS: usize = 10_000;
const TENANTS: usize = 100;
const PUSHES: usize = 20;

/// One app of tenant `t<i mod 100>`: one router on host `a<i>.example.com`, one `loadbalancer`
/// with one server on `port`, one `headers` middleware.
fn nth(i: usize, port: u16) -> Value {
    let id = format!("a{i}");
    let host = format!("a{i}.example.com");
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut app = with_middleware(
        app(&id, &[&host], &[serving("r1", addr)]),
        "h",
        "headers",
        json!({ "request": { "set": { "X-Scale": "1" } } }),
    );
    app["tenant"] = json!(format!("t{}", i % TENANTS));
    app
}

fn snapshot_of(version: u64, ports: &[u16]) -> Value {
    let tenants: Vec<Value> = (0..TENANTS)
        .map(|t| {
            json!({ "id": format!("t{t}"), "weight": 1,
                    "budget": { "max_inflight": 100, "max_buffer_bytes": 1_048_576 } })
        })
        .collect();
    let apps: Vec<Value> = ports
        .iter()
        .enumerate()
        .map(|(i, port)| nth(i, *port))
        .collect();
    json!({ "version": version, "tenants": tenants, "apps": apps })
}

/// The resident set of process `pid`, in KiB.
fn rss_kib(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("read the daemon's status")
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .expect("VmRSS")
}

/// CPU time the daemon has used, in clock ticks (`utime + stime`), to tell a push that waits from a
/// push that works.
fn cpu_ticks(pid: u32) -> u64 {
    let stat =
        std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("read the daemon's stat");
    // The command name is in parentheses and may hold spaces: count fields after the last `)`.
    let rest = stat.rsplit_once(')').expect("a command name").1;
    let mut fields = rest.split_whitespace().skip(11);
    let user: u64 = fields
        .next()
        .and_then(|field| field.parse().ok())
        .expect("utime");
    let system: u64 = fields
        .next()
        .and_then(|field| field.parse().ok())
        .expect("stime");
    user + system
}

#[tokio::test]
#[ignore = "a measurement, not a check: run it with --release and --run-ignored only"]
async fn compile_scale_ten_thousand_apps() {
    let upstream = HeadUpstream::start().await;
    let podgate = Podgate::start().await;
    let base = upstream.addr.port();
    let mut ports = vec![base; APPS];

    let first = snapshot_of(1, &ports);
    let size = first.to_string().len();
    let started = Instant::now();
    let response = podgate.push_snapshot(&first).await;
    let initial = started.elapsed();
    assert_eq!(response.status, 200, "{response:?}");
    let after_first = rss_kib(podgate.pid());

    // A push that changes one app's server port: the version goes up, another app moves each time.
    // `COMPILE_SCALE_PUSHES` changes how many, to see whether the latency keeps drifting.
    let pushes = std::env::var("COMPILE_SCALE_PUSHES")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(PUSHES);
    // `COMPILE_SCALE_PAUSE_MS` waits between pushes: a slowdown that follows the push count stays, one
    // that follows sustained load (the CPU clock) goes.
    let pause = std::env::var("COMPILE_SCALE_PAUSE_MS")
        .ok()
        .and_then(|text| text.parse().ok())
        .map_or(Duration::ZERO, Duration::from_millis);
    let mut times: Vec<Duration> = Vec::with_capacity(pushes);
    for k in 0..pushes {
        ports[k * 487 % APPS] = base.wrapping_add(1 + u16::try_from(k).expect("small"));
        let pushed = snapshot_of(2 + u64::try_from(k).expect("small"), &ports);
        tokio::time::sleep(pause).await;
        let cpu = cpu_ticks(podgate.pid());
        let started = Instant::now();
        let response = podgate.push_snapshot(&pushed).await;
        times.push(started.elapsed());
        assert_eq!(response.status, 200, "push {k}: {response:?}");
        println!(
            "compile_scale: push {k}: {:?}, daemon CPU {} ms, VmRSS {:.0} MiB",
            times[k],
            (cpu_ticks(podgate.pid()) - cpu) * 10,
            rss_kib(podgate.pid()) as f64 / 1024.0
        );
    }
    let in_order = times.clone();
    let after_pushes = rss_kib(podgate.pid());
    times.sort();
    let (min, median, max) = (times[0], times[pushes / 2], times[pushes - 1]);
    let half = pushes / 2;
    let (mut early, mut late) = (in_order[..half].to_vec(), in_order[half..].to_vec());
    early.sort();
    late.sort();

    // The daemon still serves what it compiled.
    let served = podgate.get("a42.example.com", "/").await;
    assert_eq!(served.status, 200, "{served:?}");

    println!(
        "compile_scale: {APPS} apps, {TENANTS} tenants, snapshot {:.1} MiB",
        size as f64 / 1_048_576.0
    );
    println!("compile_scale: first push {initial:?}");
    println!("compile_scale: {pushes} one-app pushes: min {min:?}, median {median:?}, max {max:?}");
    println!(
        "compile_scale: median of the first half {:?}, of the second half {:?}",
        early[early.len() / 2],
        late[late.len() / 2]
    );
    println!(
        "compile_scale: VmRSS after the first push {:.0} MiB, after the others {:.0} MiB",
        after_first as f64 / 1024.0,
        after_pushes as f64 / 1024.0
    );
}

/// The same snapshot compiled again and again in this process, with no daemon, no swap and no
/// push: whether the compile itself slows down as the process builds and frees tables, or the
/// slowdown is in what the daemon keeps between pushes. Run with `--release`.
#[test]
#[ignore = "a measurement, not a check: run it with --release and --run-ignored only"]
fn compile_scale_in_process() {
    let ports = vec![9_u16; APPS];
    let snapshot: podgate_model::Snapshot =
        serde_json::from_value(snapshot_of(1, &ports)).expect("a snapshot");
    let rounds: usize = std::env::var("COMPILE_SCALE_PUSHES")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(PUSHES);
    let mut times = Vec::with_capacity(rounds);
    for round in 0..rounds {
        let started = Instant::now();
        let table = podgate::table::RoutingTable::compile(&snapshot).expect("compiles");
        let compiled = started.elapsed();
        let started = Instant::now();
        drop(table);
        println!(
            "compile_scale_in_process: round {round}: compile {compiled:?}, drop {:?}",
            started.elapsed()
        );
        times.push(compiled);
    }
    let half = rounds / 2;
    let (mut early, mut late) = (times[..half].to_vec(), times[half..].to_vec());
    early.sort();
    late.sort();
    println!(
        "compile_scale_in_process: median compile of the first half {:?}, of the second half {:?}",
        early[early.len() / 2],
        late[late.len() / 2]
    );
}
