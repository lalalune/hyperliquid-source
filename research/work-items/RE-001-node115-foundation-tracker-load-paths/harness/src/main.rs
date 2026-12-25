//! FileModTimeTracker<T>::reload_if_changed and node115-base read_from_file::<T> for five configuration files.
//! Type names come from the node strings of each JSON visitor where they exist. Field types are chosen so that the
//! layout, the drop code and the decoder calls agree with the node; they are not otherwise established.
use base::{file_mod_time_tracker::{Tracked, TrackedPath}, FileModTimeTracker};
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

/// Element stand-ins for node115-date-time-display ack_codec: an acknowledgement and an ignore rule.
#[derive(Deserialize, Serialize, Default)]
pub struct BugAlertAck { pub id: String, pub until: u64 }

#[derive(Deserialize, Serialize, Default)]
pub struct Ignore { pub until: u64, pub required_matches: Vec<String> }

/// bug_alert_ack.json (reader 0x1503670).
#[derive(Deserialize, Serialize, Default)]
pub struct BugAlertAcks(pub Vec<BugAlertAck>);
impl Tracked for BugAlertAcks { const NAME: &'static str = "bug_alert_ack"; }

/// crit_msg_ignore.json (reader 0x15039e0).
#[derive(Deserialize, Serialize, Default)]
pub struct CritMsgIgnores(pub Vec<Ignore>);
impl Tracked for CritMsgIgnores { const NAME: &'static str = "crit_msg_ignore"; }

/// The critical-message initializer 0x150c020 loads crit_msg_ignore (crit_msg.rs:766:13), then bug_alert_ack (767:13).
#[inline(never)]
pub fn critical_trackers() -> (FileModTimeTracker<CritMsgIgnores>, FileModTimeTracker<BugAlertAcks>) {
    let ignores = FileModTimeTracker::tracked();
    let acks = FileModTimeTracker::tracked();
    (ignores, acks)
}

/// The two fixed-path loaders (node 0x2c7ee90 and 0x2c7f100), in their own module of the executable crate.
pub mod loaders {
    use base::node_files::{FirewallIps, NodeConfig};
    use base::FileModTimeTracker;

    /// 0x2c7ee90: {cham_dir}/hyperliquid_data/node_config.json, loaded without a fallback.
    #[inline(never)]
    #[track_caller]
    pub fn node_config() -> anyhow::Result<FileModTimeTracker<NodeConfig>> {
        FileModTimeTracker::load(format!("{}/hyperliquid_data/node_config.json", base::static_config::STATIC_CONFIG.cham_dir))
    }
    
    /// 0x2c7f100: {cham_dir}/file_mod_time_tracker/firewall_ips.json, loaded without a fallback.
    #[inline(never)]
    #[track_caller]
    pub fn firewall_ips() -> anyhow::Result<FileModTimeTracker<FirewallIps>> {
        FileModTimeTracker::load(base::static_config::tracked_path::<FirewallIps>().path)
    }
}

/// Callers in another unit keep the two loaders external, as their four direct callers each (other units) do in the node.
#[inline(never)]
pub fn use_node_config() { black_box(loaders::node_config().is_ok()); }
#[inline(never)]
pub fn use_firewall_ips() { black_box(loaders::firewall_ips().is_ok()); }

fn main() {
    black_box(use_node_config as fn());
    black_box(use_firewall_ips as fn());
    black_box(critical_trackers as fn() -> _);
    black_box(gossip_reload_path as fn(String) -> _);
    black_box(gossip_override as fn(String, &Chain) -> _);
    black_box(heartbeat_jailing as fn(&str) -> _);
    black_box(ip_overrides as fn(TrackedPath) -> _);
    black_box(base::u::ext_a::is as fn(&str) -> bool);
    black_box(base::u::ext_b::is as fn(&str) -> bool);
    black_box(FileModTimeTracker::<Multiplier>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<LatencyJail>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<ValidatorConfig>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<GossipConfig>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<IpOverrides>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<base::node_files::FirewallIps>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<base::node_files::NodeConfig>::reload_if_changed as fn(&mut _) -> _);
}
