#![allow(dead_code)]
use std::collections::{BTreeSet, VecDeque};
use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct User(alt_state_decode::Address);

#[derive(Deserialize)]
struct DeployerState {
    at: u64,
    ndo: u64,
    vnm: String,
    a: bool,
    sd: SmallMap<u8, BTreeSet<User>>,
}

#[derive(Deserialize)]
// Layout witness for the set, ring and 224-byte nested rows, not a wire schema.
struct BookUser {
    b: BTreeSet<u64>,
    r: VecDeque<u64>,
    u: SmallMap<u64, (Vec<u64>, [u64; 24])>,
}

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<SmallMap<User, DeployerState>>(data)));
    drop(black_box(serde_json::from_slice::<SmallMap<User, DeployerState>>(data)));
    drop(black_box(serde_json::from_slice::<SmallMap<User, BookUser>>(data)));
    drop(black_box(rmp_serde::from_slice::<SmallMap<User, BookUser>>(data)));
}

const _: () = assert!(size_of::<(User, DeployerState)>() == 104);
const _: () = assert!(size_of::<(User, BookUser)>() == 112);
