//! Independent model of node #115 0x239ad30 (MIT): btree_map::ExtractIf::next for the BTreeMap::retain
//! call of the consensus mempool (caller 0x2e157c0, node/src/consensus/mempool.rs:516). Only the machine
//! code is compared. Names and the opaque fields are stand-ins; the layout is the one #115 reads:
//! key 32 bytes, value 0x178 bytes with the selector niche at value+0x18 (0x8000000000000001 picks the
//! height at value+0x50, anything else the one at value+0xa0).
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The dataful variant: its leading Option<String> takes niche 0x8000000000000000.
pub struct Full { pub tag: Option<String>, pub a: [u64; 14], pub height: u64, pub b: [u64; 26] }
/// The second variant, tag 0x8000000000000001 in word 0; height at variant offset 0x30.
#[repr(C)]
pub struct Short { pub a: [u64; 6], pub height: u64, pub b: [u64; 36] }
pub enum Body { Full(Full), Short(Short) }
pub struct Entry { pub keys: Vec<[u8; 32]>, pub body: Body }

impl Entry {
    fn height(&self) -> u64 {
        match &self.body { Body::Short(s) => s.height, Body::Full(f) => f.height }
    }
}

/// Keep the entries whose height + 1 (saturating) reaches the limit; collect the keys of the others.
#[inline(never)]
pub fn prune(map: &mut BTreeMap<[u8; 32], Entry>, limit: &u64, removed: &mut Vec<[u8; 32]>) {
    map.retain(|k, v| {
        if v.height().saturating_add(1) < *limit { removed.push(*k); false } else { true }
    });
}

fn main() {
    let mut m: BTreeMap<[u8; 32], Entry> = black_box(BTreeMap::new());
    let mut out = Vec::new();
    prune(&mut m, black_box(&7), &mut out);
    black_box((m, out));
    black_box(up::add as fn(&mut Vec<[u8; 32]>, [u8; 32]));
}
