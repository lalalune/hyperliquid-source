//! FileModTimeTracker<T>::reload_if_changed and node115-base read_from_file::<T> for five configuration files.
//! Type names come from the node strings of each JSON visitor where they exist. Field types are chosen so that the
//! layout, the drop code and the decoder calls agree with the node; they are not otherwise established.
use base::FileModTimeTracker;
use serde::Deserialize;
use std::{collections::BTreeSet, hint::black_box, net::Ipv4Addr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// IP limiter alert configuration (refresh 0x57d32a0, registered by RE-012-node115-ip-config-reader).
#[derive(Deserialize)]
pub struct Multiplier { pub bucket_limit_mult_threshold: u64 }

/// An f64 and a bool; the node visitor 0x5265790 names latency, jail and dry_run fields. Stand-in names.
#[derive(Deserialize)]
pub struct LatencyJail { pub value: f64, pub flag: bool }

/// The node visitor 0x52633c0 is "struct ValidatorConfig" with keys and sentry_ips. Stand-in fields.
#[derive(Deserialize)]
pub struct ValidatorConfig { pub ips: Vec<Ipv4Addr>, pub a: u64, pub b: u64, pub c: u64, pub d: u64 }

/// The node visitor 0x5261d90 names root_node_ips, try_new_peers and gossip fields. Stand-in fields.
#[derive(Deserialize)]
pub struct GossipConfig { pub limit: Option<u64>, pub roots: Vec<Ipv4Addr>, pub peers: BTreeSet<Ipv4Addr>, pub flags: [bool; 4] }

/// The node visitor 0x5260b00 has exactly the fields enabled and ip_to_override_index.
#[derive(Deserialize)]
pub struct IpOverrides { pub enabled: bool, pub ip_to_override_index: base::l1_map::L1Map<Ipv4Addr, usize> }

fn main() {
    black_box(base::u::ext_a::is as fn(&str) -> bool);
    black_box(base::u::ext_b::is as fn(&str) -> bool);
    black_box(FileModTimeTracker::<Multiplier>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<LatencyJail>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<ValidatorConfig>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<GossipConfig>::reload_if_changed as fn(&mut _) -> _);
    black_box(FileModTimeTracker::<IpOverrides>::reload_if_changed as fn(&mut _) -> _);
}
