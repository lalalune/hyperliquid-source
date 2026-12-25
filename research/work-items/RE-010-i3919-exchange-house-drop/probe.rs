#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub enum Map<K: Ord, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
struct Info {
    name: String,
    flags: u64,
}
pub struct Margin {
    name: String,
    tiers: Map<u64, [u64; 4]>,
    token: u64,
}
struct Meta {
    assets: Vec<Info>,
    tables: Map<u32, Margin>,
    token_name: String,
    params: [u64; 2],
}
struct Users {
    users: BTreeMap<[u8; 20], Vec<String>>,
    positions: BTreeSet<[u8; 20]>,
    orders: Vec<Vec<String>>,
    removed: Vec<Vec<u64>>,
    tracker: [u64; 17],
}
struct Oracle {
    updates: BTreeMap<u32, Vec<String>>,
    rows: Vec<Vec<u64>>,
    states: VecDeque<Vec<String>>,
    other: [u64; 44],
}
struct InnerMode {
    config: Box<[Vec<u64>]>,
    caps: BTreeMap<u32, Vec<u64>>,
    more: Box<[String]>,
    data: [u64; 35],
}
struct Mode(InnerMode);
// The two layouts have indistinguishable parent code.
#[cfg(not(alternative))]
type Compact<K, V> = Map<K, V>;
#[cfg(not(alternative))]
type VolumeKey = u32;
#[cfg(not(alternative))]
type HaltKey = u64;
#[cfg(alternative)]
type VolumeKey = u64;
#[cfg(alternative)]
type HaltKey = u32;
#[cfg(alternative)]
enum Compact<K: Ord, V> {
    Small(Vec<(K, V)>, u64),
    Large(BTreeMap<K, V>),
}
pub struct House {
    meta: Meta,
    user_states: Users,
    oracle: Oracle,
    vlms: Compact<VolumeKey, [u64; 2]>,
    halted: BTreeMap<HaltKey, ()>,
    override_dist: Compact<u64, u64>,
    external: Compact<u64, u64>,
    isolated: Compact<u64, u64>,
    mode: Mode,
    tail: [u64; 6],
}
#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(std::ptr::drop_in_place::<House> as unsafe fn(*mut House));
}
#[inline(never)]
fn keep_iter<K, V>(mut iter: std::collections::btree_map::IntoIter<K, V>) {
    std::hint::black_box(iter.next());
}
#[unsafe(no_mangle)]
pub fn keep() {
    keep_iter(BTreeMap::<u64, u64>::new().into_iter());
    keep_iter(BTreeMap::<HaltKey, ()>::new().into_iter());
    std::hint::black_box(std::ptr::drop_in_place::<BTreeMap<VolumeKey, [u64; 2]>> as unsafe fn(_));
    std::hint::black_box(std::ptr::drop_in_place::<BTreeMap<u32, Margin>> as unsafe fn(_));
}
extern crate alloc_glue;

// Verify the observed element stride and the pointer adjustments for calls.
// The contents of Users, Oracle and Mode are opaque layout stand-ins.
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<House>() == 0x510);
    assert!(size_of::<Info>() == 32);
    assert!(size_of::<(u32, Margin)>() == 72);
    assert!(offset_of!(House, meta) == 0);
    assert!(offset_of!(Meta, tables) == 0x30);
    assert!(offset_of!(House, user_states) == 0x60);
    assert!(offset_of!(House, oracle) == 0x148);
    assert!(offset_of!(House, vlms) == 0x2f8);
    assert!(offset_of!(House, override_dist) == 0x318);
    assert!(offset_of!(House, external) == 0x338);
    assert!(offset_of!(House, isolated) == 0x358);
    assert!(offset_of!(House, mode) == 0x378);
    assert!(offset_of!(House, halted) == 0x4c8);
};
