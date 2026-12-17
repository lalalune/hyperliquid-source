#![forbid(unsafe_code)]

use l1_stub::{validator_profile_validate, ValidatorProfile};
use std::hint::black_box;
use std::net::Ipv4Addr;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

fn main() {
    let profile = ValidatorProfile {
        name: black_box(String::from("validator")),
        description: black_box(String::from("description")),
        commission_bps: black_box(500),
        node_ip: black_box(Ipv4Addr::new(1, 2, 3, 4)),
        rest: black_box([0; 7]),
    };
    let res = validator_profile_validate(profile, black_box(false), black_box(Some(1000)));
    let _ = black_box(res);
}
