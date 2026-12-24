//! Independent model of node #115 0x239d3b0 (MIT): btree_map::ExtractIf::next for a BTreeMap::retain call of
//! the consensus mempool (caller 0x2e157c0, node/src/consensus/mempool.rs:516). Only the machine code is
//! compared. Names and the opaque fields are stand-ins; the layout is the one #115 reads: key 32 bytes, value
//! 0x58 bytes with a NaiveDateTime at +0 and a capacity niche at +0x10, a BTreeSet<[u8; 32]> of keys to keep,
//! and a Vec of 44-byte (NaiveDateTime, key) rows for the removed entries. The 20-second constant is the f64 at
//! #115 0x459b70.
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

/// repr(C) keeps the timestamp at +0 and the vector (its capacity niche) at +0x10, as the node reads them.
#[repr(C)]
pub struct Pending { pub t: NaiveDateTime, pub s: Vec<u8>, pub rest: [u64; 6] }

/// Keep entries younger than 20 seconds and entries whose key is in the kept set; record the others.
#[inline(never)]
pub fn expire(m: &mut BTreeMap<[u8; 32], Pending>, now: &NaiveDateTime, kept: &BTreeSet<[u8; 32]>,
              removed: &mut Vec<(NaiveDateTime, [u8; 32])>) {
    m.retain(|k, v| {
        let (key, t) = (*k, v.t);
        if support::add_seconds(&t, 20.0) >= *now || kept.contains(&key) { true } else { removed.push((t, key)); false }
    });
}

fn main() {
    let mut m: BTreeMap<[u8; 32], Pending> = black_box(BTreeMap::new());
    let now = black_box(NaiveDateTime::MIN);
    let kept = black_box(BTreeSet::new());
    let mut out = Vec::new();
    expire(&mut m, &now, &kept, &mut out);
    black_box((m, out));
    black_box(up::add as fn(&mut Vec<(NaiveDateTime, [u8; 32])>, (NaiveDateTime, [u8; 32])));
}
