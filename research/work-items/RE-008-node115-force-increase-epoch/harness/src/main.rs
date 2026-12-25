//! Clean-room model of the forced epoch increase of the staking snapshots, node #115 0x36c93c0. All names are ours.
use chrono::NaiveDateTime;
use l1_map::L1Map;
use sign::{Chain, Fault};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

mod jem;
pub mod l1_map;
pub mod sign;
pub mod snapshots;

#[global_allocator]
static ALLOCATOR: jem::Jem = jem::Jem;

pub type Key = [u8; 32];
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
/// r, s and v.
#[derive(Clone, Copy)]
pub struct Signature([u64; 9]);

/// The 112-byte error enum of the node. The tags in use were read from the code. The variants below 16 are stand-ins:
/// they give the drop function enough arms to stay a call.
#[allow(dead_code)]
#[repr(u16)]
pub enum Status {
    Wide([u128; 6]) = 0,
    Names(Vec<String>) = 7,
    Text(String) = 8,
    Tree(BTreeMap<u64, String>) = 9,
    Boxed(Box<dyn std::error::Error>) = 10,
    Pair(String, Vec<u64>) = 11,
    Nested(Option<Vec<Vec<u8>>>) = 12,
    Recovery(Fault) = 0x7e,
    NoValidator = 0x98,
    NoSnapshot = 0x9b,
    StaleEpoch = 0x9c,
    NoQuorum = 0x9d,
    SignerMismatch = 0x12e,
    EpochOutOfRange(u64) = 0x154,
    TooManyRows(std::mem::MaybeUninit<[u64; 3]>, usize) = 0x158,
    Last = 0x1a1,
}

#[allow(dead_code)]
#[repr(C)]
pub struct Validator {
    delegations: L1Map<Address, u64>,
    hot: Address,
    cold: Address,
}
#[repr(C)]
pub struct Snapshot {
    validators: L1Map<Key, Validator>,
    time: NaiveDateTime,
}
#[repr(C)]
pub struct Snapshots {
    by_epoch: L1Map<u64, Snapshot>,
    live: Snapshot,
    period: NonZeroU64,
    active: u64,
    next: u64,
}
#[repr(C)]
pub struct ForceIncreaseEpoch {
    signatures: L1Map<Key, Signature>,
    epoch: u64,
    nonce: u64,
}

pub static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());

/// Second users of two std functions, which the node also calls from elsewhere: with one user LLVM would inline them.
pub fn another_set_user(set: &mut BTreeSet<Key>, key: &Key) -> bool {
    set.replace(*key).is_none()
}
pub fn another_rows_user(rows: BTreeMap<Key, Signature>) -> u64 {
    rows.into_iter().fold(0, |a, (_, s)| a ^ s.0[0])
}

fn main() {
    black_box(Snapshots::force_increase_epoch as fn(_, _, _) -> _);
    black_box((another_set_user as fn(_, _) -> _, another_rows_user as fn(_) -> _));
    // The search has users in other units of the node, so its arguments keep their form.
    black_box((l1_map::search::<u64, Snapshot> as fn(_, _) -> _, l1_map::search::<Key, Validator> as fn(_, _) -> _));
}
