//! FileModTimeTracker<T>::reload_if_changed and node115-base read_from_file::<T> for five configuration files.
//! Type names come from the node strings of each JSON visitor where they exist. Field types are chosen so that the
//! layout, the drop code and the decoder calls agree with the node; they are not otherwise established.
use base::{file_mod_time_tracker::TrackedPath, FileModTimeTracker};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, hint::black_box, net::Ipv4Addr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// IP limiter alert configuration (refresh 0x57d32a0, registered by RE-012-node115-ip-config-reader).
#[derive(Deserialize)]
pub struct Multiplier { pub bucket_limit_mult_threshold: u64 }

/// An f64 and a bool; the node visitor 0x5265790 names latency, jail and dry_run fields. Stand-in names.
#[derive(Deserialize, Serialize)]
pub struct LatencyJail { pub value: f64, pub flag: bool }

/// The node visitor 0x52633c0 is "struct ValidatorConfig" with keys and sentry_ips. Stand-in fields.
#[derive(Deserialize)]
pub struct ValidatorConfig { pub ips: Vec<Ipv4Addr>, pub a: u64, pub b: u64, pub c: u64, pub d: u64 }

/// The node visitor 0x5261d90 is "struct GossipConfigInner" with six fields. Field types and offsets follow
/// RE-012-node115-gossip-config-field-types (n_gossip_peers +0x0, root_node_ips +0x10, reserved_peer_ips +0x28,
/// try_new_peers +0x40, split_client_blocks +0x41, chain +0x42); declaration order follows the visitor strings.
#[derive(Deserialize, Serialize)]
pub enum RootNodeIp { Ip(Ipv4Addr) }

#[derive(Deserialize, Serialize, Clone, Copy)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

#[derive(Deserialize, Serialize)]
pub struct GossipConfig {
    pub root_node_ips: Vec<RootNodeIp>,
    pub try_new_peers: bool,
    pub chain: Chain,
    pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
    pub n_gossip_peers: Option<usize>,
    pub split_client_blocks: bool,
}

/// The node visitor 0x5260b00 has exactly the fields enabled and ip_to_override_index.
#[derive(Deserialize, Default)]
pub struct IpOverrides { pub enabled: bool, pub ip_to_override_index: base::l1_map::L1Map<Ipv4Addr, usize> }

/// Stand-in: the node writes IpOverrides with its own serializer (0x2acc860 JSON, 0x2accb90 MessagePack), called
/// out of line from the writer 0x26a4e10. Only the call boundary matters for the constructor.
impl Serialize for IpOverrides {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("IpOverrides", 1)?;
        s.serialize_field("enabled", &self.enabled)?;
        s.end()
    }
}

/// Round 7: the node visitor is "struct EvmRpcConfig" (0x480dfc) with the four field names at 0x480e73, in this
/// order. 0x16e5710 builds the default 16, 0.15, 16, 5.0 in that order; the time limits are f64 (0x3fc3333333333333).
#[derive(Deserialize, Serialize)]
pub struct EvmRpcConfig {
    pub max_concurrent_expensive_calls: usize,
    pub expensive_call_time_limit: f64,
    pub max_concurrent_get_logs_calls: usize,
    pub get_logs_time_limit: f64,
}

/// The caller 0x175ceb0 (evm_rpc/src/expensive_call_limiter.rs:46:98) passes the path record with create = false
/// and no capture.
#[inline(never)]
pub fn evm_rpc_config(file: TrackedPath) -> FileModTimeTracker<EvmRpcConfig> {
    FileModTimeTracker::load_or_default(file, || EvmRpcConfig {
        max_concurrent_expensive_calls: 16, expensive_call_time_limit: 0.15,
        max_concurrent_get_logs_calls: 16, get_logs_time_limit: 5.0 })
}

/// The caller 0x5a71ee0 (heartbeat_tracker.rs:59:39) passes create = true and the default 0.15 / true.
#[inline(never)]
pub fn heartbeat_jailing(dir: &str) -> FileModTimeTracker<LatencyJail> {
    let path = format!("{dir}/file_mod_time_tracker/{}.json", "heartbeat_jailing_config");
    FileModTimeTracker::load_or_default(TrackedPath { path, create: true }, || LatencyJail { value: 0.15, flag: true })
}

/// The caller 0x5644c40 passes override_gossip_config.json, create = false and its chain byte by reference.
#[inline(never)]
pub fn gossip_override(path: String, chain: &Chain) -> FileModTimeTracker<GossipConfig> {
    FileModTimeTracker::load_or_default(TrackedPath { path, create: false }, || GossipConfig {
        root_node_ips: Vec::new(), try_new_peers: true, chain: *chain, reserved_peer_ips: BTreeSet::new(),
        n_gossip_peers: None, split_client_blocks: false })
}

/// The callers 0x2aec55f and 0x2cb7b7f (node.rs:303:96) pass the path and create flag by reference and no default
/// capture: the default is IpOverrides::default.
#[inline(never)]
pub fn ip_overrides(file: TrackedPath) -> FileModTimeTracker<IpOverrides> {
    FileModTimeTracker::load_or_default(file, IpOverrides::default)
}

/// 0x5644c40 also calls the loader 0x57d25e0 directly (at 0x56450c3).
#[inline(never)]
#[track_caller]
pub fn gossip_reload_path(path: String) -> anyhow::Result<FileModTimeTracker<GossipConfig>> {
    FileModTimeTracker::load(path)
}

fn main() {
    black_box(gossip_reload_path as fn(String) -> _);
    black_box(gossip_override as fn(String, &Chain) -> _);
    black_box(heartbeat_jailing as fn(&str) -> _);
    black_box(ip_overrides as fn(TrackedPath) -> _);
    black_box(evm_rpc_config as fn(TrackedPath) -> _);
    black_box(base::u::ext_a::is as fn(&str) -> bool);
    black_box(base::u::ext_b::is as fn(&str) -> bool);
    black_box(FileModTimeTracker::<Multiplier>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<LatencyJail>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<ValidatorConfig>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<GossipConfig>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<IpOverrides>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<EvmRpcConfig>::reload_if_changed as fn(&mut _) -> _);
}
