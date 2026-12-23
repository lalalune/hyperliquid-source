//! Indented JSON writers of the staking links between users.
use list_writers::{Address, Digest, L1Map, Shown};
use serde::Serialize;
use std::hint::black_box;

#[derive(Serialize)]
enum StakingLink {
    Requested { staking_user: Address },
    TradingUser { staking_user: Address },
    StakingUser { trading_user: Address },
}

#[derive(Serialize)]
enum Permission {
    Named { user: Address, digest: Digest },
    Open { user: Address },
    Shown(Shown),
}

#[derive(Serialize)]
struct Links {
    epoch: u64,
    user_to_staking_link2: L1Map<Address, StakingLink>,
    link: StakingLink,
    permissions: Vec<Permission>,
}

#[derive(Serialize)]
struct Change {
    user: Address,
    old: Option<StakingLink>,
    new: StakingLink,
    permission: Permission,
    name: String,
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Users that still wait for the answer to their request.
fn requested(links: &L1Map<Address, StakingLink>) -> Vec<Address> {
    links
        .iter()
        .filter(|(_, link)| matches!(link, StakingLink::Requested { .. }))
        .map(|(user, _)| *user)
        .collect()
}

type Writer<T> = fn(&T) -> serde_json::Result<Vec<u8>>;

fn main() {
    black_box(requested as fn(&L1Map<Address, StakingLink>) -> Vec<Address>);
    black_box((|x| serde_json::to_vec_pretty(x)) as Writer<Links>);
    black_box((|x| serde_json::to_vec_pretty(x)) as Writer<Change>);
    black_box((|x| serde_json::to_vec_pretty(x)) as Writer<Vec<Permission>>);
}
