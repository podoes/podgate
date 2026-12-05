//! From the containers the daemon lists to the apps the source declares.
//!
//! Which containers count, which network gives the address, which tenant they belong to: the
//! decisions that are Docker's. The labels themselves are read by [`super::labels`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use crate::source::{Origin, SourceApp, TenantClaim};

use super::Settings;
use super::labels::{self, Labels, Member};
use super::model::{Container, Readiness};

const COMPOSE_SERVICE: &str = "com.docker.compose.service";

/// The apps of one pass over the containers, and what was left out and why.
#[derive(Debug, Default)]
pub(super) struct Built {
    pub(super) apps: Vec<SourceApp>,
    /// One line per container that carries labels but is not used.
    pub(super) reports: Vec<Box<str>>,
}

struct Candidate<'a> {
    container: &'a Container,
    labels: Labels,
    app: Box<str>,
    /// `None` for a stopped container that keeps a sleeping app in the snapshot.
    server: Option<SocketAddr>,
    claim: TenantClaim,
}

/// Builds the apps of `containers`.
///
/// `first_seen` remembers when each app was first seen, so an older app keeps its place in a
/// conflict across passes; it keeps only the apps of this pass.
pub(super) fn build(
    source: &str,
    settings: &Settings,
    containers: &[Container],
    first_seen: &mut BTreeMap<Box<str>, u64>,
) -> Built {
    let mut built = Built::default();
    let mut containers: Vec<&Container> = containers
        .iter()
        .filter(|container| matches!(container.readiness, Readiness::Serving | Readiness::Stopped))
        .collect();
    containers.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));

    let mut groups: BTreeMap<Box<str>, Vec<Candidate<'_>>> = BTreeMap::new();
    let mut sleeping: BTreeMap<Box<str>, Vec<Candidate<'_>>> = BTreeMap::new();
    for container in containers {
        let enable = container
            .labels
            .get("podgate.enable")
            .or_else(|| container.labels.get("traefik.enable"));
        let exposed = match enable.map(String::as_str) {
            Some(value) if value.eq_ignore_ascii_case("false") => false,
            // Any other value is for the label parser to reject, with a report.
            Some(_) => true,
            None => settings.exposed_by_default,
        };
        if !exposed {
            continue;
        }
        let stopped = container.readiness == Readiness::Stopped;
        match candidate(settings, container) {
            Ok(candidate) => {
                if stopped {
                    // A stopped container keeps its app in the snapshot only when the app asks
                    // to sleep. A running container of the same app wins over every stopped one.
                    if candidate.labels.definition.scale_to_zero.is_some() {
                        sleeping
                            .entry(candidate.app.clone())
                            .or_default()
                            .push(candidate);
                    }
                } else {
                    // The source reads this label itself (`candidate`), so it is not a problem.
                    for problem in
                        candidate.labels.problems.iter().filter(|problem| {
                            !problem.key.eq_ignore_ascii_case(super::NETWORK_LABEL)
                        })
                    {
                        built.reports.push(report(container, &problem.to_string()));
                    }
                    groups
                        .entry(candidate.app.clone())
                        .or_default()
                        .push(candidate);
                }
            }
            Err(why) => {
                // A stopped container that cannot be read is not reported: it may belong to an
                // app that is not ours, or to a deploy that never ran.
                if !stopped {
                    built.reports.push(report(container, &why));
                }
            }
        }
    }
    for (app, candidates) in sleeping {
        groups.entry(app).or_insert(candidates);
    }

    let mut seen = BTreeMap::new();
    for (app, candidates) in groups {
        let members: Vec<Member<'_>> = candidates
            .iter()
            .map(|candidate| Member {
                name: &candidate.container.name,
                labels: &candidate.labels,
                server: candidate.server,
                claim: &candidate.claim,
                created: candidate.container.created,
            })
            .collect();
        let assembled = match labels::assemble(&app, &members) {
            Ok(assembled) => assembled,
            Err(why) => {
                for candidate in &candidates {
                    built
                        .reports
                        .push(report(candidate.container, &why.to_string()));
                }
                continue;
            }
        };
        for (index, why) in &assembled.rejected {
            built
                .reports
                .push(report(candidates[*index].container, &why.to_string()));
        }
        let rejected: BTreeSet<usize> =
            assembled.rejected.iter().map(|(index, _)| *index).collect();
        let oldest = candidates
            .iter()
            .enumerate()
            .filter(|(index, _)| !rejected.contains(index))
            .map(|(_, candidate)| candidate.container.created)
            .min()
            .unwrap_or(0);
        let first = *first_seen.get(&app).unwrap_or(&oldest);
        seen.insert(app.clone(), first);
        built.apps.push(SourceApp {
            origin: Origin {
                source: source.into(),
                object: app,
                first_seen: first,
            },
            tenant: assembled.claim,
            app: assembled.app,
        });
    }
    *first_seen = seen;
    built
}

fn report(container: &Container, why: &str) -> Box<str> {
    let short: String = container.id.chars().take(12).collect();
    format!("container {} ({short}): {why}", container.name).into()
}

/// The name of the one service the container's `traefik.http.services.<name>.*` labels define.
fn traefik_service(container: &Container) -> Option<&str> {
    const PREFIX: &str = "traefik.http.services.";
    let mut names = container.labels.keys().filter_map(|key| {
        let head = key.get(..PREFIX.len())?;
        head.eq_ignore_ascii_case(PREFIX)
            .then(|| key[PREFIX.len()..].split('.').next())
            .flatten()
    });
    let first = names.next()?;
    names.all(|name| name == first).then_some(first)
}

/// The labels, address and tenant claim of one container, or why it is not used.
fn candidate<'a>(settings: &Settings, container: &'a Container) -> Result<Candidate<'a>, String> {
    let labels = labels::parse(
        container
            .labels
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    )
    .map_err(|why| why.to_string())?;
    let app = match &labels.app {
        Some(app) => app.clone(),
        // A fleet that names containers per deployment or replica still has one Traefik service.
        None => match traefik_service(container) {
            Some(service) => labels::identifier("app", service).map_err(|why| why.to_string())?,
            None => {
                let default = container
                    .labels
                    .get(COMPOSE_SERVICE)
                    .map_or(&*container.name, String::as_str);
                labels::identifier("app", default).map_err(|why| why.to_string())?
            }
        },
    };
    let port = labels
        .port
        .ok_or("podgate.port: is required, the port the container listens on")?;

    // The networks of the source the container is attached to, in preference order, and the
    // addresses it has on them. A stopped container keeps its attachments but has no server.
    let mut attached: Vec<&str> = Vec::new();
    let mut reachable: Vec<(&str, std::net::IpAddr)> = Vec::new();
    for entry in &settings.networks {
        for (network, address) in &container.networks {
            if super::network_matches(entry, network) && !attached.contains(&network.as_str()) {
                attached.push(network.as_str());
                if let Some(address) = address {
                    reachable.push((network.as_str(), *address));
                }
            }
        }
    }
    // The container may say which of the source's networks to use; it cannot name another one.
    let chosen = container
        .labels
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(super::NETWORK_LABEL))
        .map(|(_, value)| value.trim());
    if let Some(chosen) = chosen {
        let Some(at) = attached.iter().position(|network| *network == chosen) else {
            return Err(format!(
                "{}: {chosen:?} is not a network of the source that the container has an address on",
                super::NETWORK_LABEL
            ));
        };
        let picked = attached.remove(at);
        attached.insert(0, picked);
        if container.readiness == Readiness::Serving {
            let Some(at) = reachable.iter().position(|(network, _)| *network == chosen) else {
                return Err(format!(
                    "{}: {chosen:?} is not a network of the source that the container has an address on",
                    super::NETWORK_LABEL
                ));
            };
            let picked = reachable.remove(at);
            reachable.insert(0, picked);
        }
    }
    let server = if container.readiness == Readiness::Serving {
        let Some(&(_, address)) = reachable.first() else {
            let attached: Vec<&str> = container.networks.keys().map(String::as_str).collect();
            return Err(format!(
                "skipped: no address on {} (attached to {attached:?}); a server is only ever the container's address on a configured network",
                settings.networks.join(" or ")
            ));
        };
        Some(SocketAddr::new(address, port))
    } else {
        None
    };

    let names: Vec<&str> = if container.readiness == Readiness::Serving {
        reachable.iter().map(|(network, _)| *network).collect()
    } else {
        attached
    };
    let claim = settings.tenants.claim(&names, labels.tenant.as_deref())?;
    Ok(Candidate {
        container,
        labels,
        app,
        server,
        claim,
    })
}
