//! Every integration test of this crate, linked once.
//!
//! Not here, each with its own binary because it needs process-wide state of its own: `acme_dns`
//! (a process-global `try_init`) and the `*_logs` files (a thread-local tracing subscriber).

mod common;

mod acme_broker;
mod consul;
mod core;
mod docker;
mod ecs;
mod etcd;
mod file_source;
mod http_source;
mod internal_ca;
mod kubernetes_crd;
mod kubernetes_gateway;
mod kubernetes_ingress;
mod kubernetes_l4_routes;
mod kubernetes_status;
mod kv_layouts;
mod nomad;
mod redis_source;
mod secrets;
mod swarm;
mod traefik_file;
mod traefik_rules;
