use base::FileModTimeTracker;
use std::{hint::black_box, net::Ipv4Addr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(serde::Deserialize, serde::Serialize, Default)]
pub struct IpOverrides {
    #[serde(default, skip_serializing_if = "base::u::is_default")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "base::u::is_default")]
    pub ip_to_override_index: base::l1_map::L1Map<Ipv4Addr, usize>,
}

fn main() {
    black_box(FileModTimeTracker::<IpOverrides>::load as *const ());
    black_box(base::u::ext_a::is as fn(&str) -> bool);
    black_box(base::u::ext_b::is as fn(&str) -> bool);
    black_box(FileModTimeTracker::<IpOverrides>::reload_if_changed as fn(&mut _) -> _);
}
