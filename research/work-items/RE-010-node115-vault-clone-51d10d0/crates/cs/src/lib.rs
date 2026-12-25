#![allow(dead_code)]
// Layout stand-ins for the map and address (names are ours). The node clones a BTreeMap<[u64; 4], C7> (clone_subtree 0x5235990), which
// calls the derived C7::clone out of line (0x51f9480). The declaration order n, o, r, m, a, x, b is the only one of
// the 840 orders that keeps n, o, m in sequence whose clone equals 0x51f9480 (offline.log).
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

// A small map is a ring of pairs, a large one a tree. The tag sits in the ring's capacity.
#[derive(Clone)]
pub enum Rep<K, V> {
    Small(VecDeque<(K, V)>),
    Big(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct A(pub [u8; 20]);
// Field names and declaration order of Vault follow the vault tracker type recovered in
// RE-001-node115-p08-book-drop (harness/l/src/trackers.rs). Time is chrono-like (packed date, secs, nanos).
#[derive(Clone)]
pub struct Time { pub date: core::num::NonZeroI32, pub secs: u32, pub nanos: u32 }
#[derive(Clone)]
pub struct Duration(pub f64);
#[derive(Clone)]
pub enum VaultStatus { Enabled, Blocked }
#[derive(Clone)]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent { child_addresses: BTreeSet<A> },
}
#[derive(Clone)]
pub struct VaultUserState(pub [u64; 6]);

// Value type of BTreeMap<A, Vault>; its clone_subtree is 0x5232e10, which calls this derived clone out of line (0x51d10d0).
#[derive(Clone)]
pub struct Vault {
    pub name: String,
    pub description: String,
    pub create_time: Time,
    pub vault_user: A,
    pub leader: A,
    pub user_states: L1Map<A, VaultUserState>,
    pub leader_commission: f64,
    pub is_closed: bool,
    pub lockup_duration: Duration,
    pub allow_deposits: bool,
    pub relationship: VaultRelationship,
    pub always_close_on_withdraw: bool,
    pub s: VaultStatus,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Vault>() == 0xb8);
    assert!(offset_of!(Vault, relationship) == 0);
    assert!(offset_of!(Vault, name) == 0x20);
    assert!(offset_of!(Vault, user_states) == 0x50);
    assert!(offset_of!(Vault, create_time) == 0x80);
    assert!(offset_of!(Vault, vault_user) == 0x8c);
};

#[inline(never)]
pub fn run() {
    black_box(<BTreeMap<A, Vault> as Clone>::clone as fn(&BTreeMap<A, Vault>) -> BTreeMap<A, Vault>);
}
