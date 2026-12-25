// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 FDE 0x447ebf0..0x447ede4 (500 B): consume a set of
//! 20-byte user keys and, for each, set the time field of that user's record in a per-user
//! IndexMap, inserting a default record when the user is absent. Called through a GOT slot
//! (0x64e7a00) from three dex-registry functions. Names, the padding before the map, the
//! record's other fields and the Time representation are layout stand-ins: only the offsets
//! (map at +0x60, record 0x74 bytes in a 0x98-byte bucket, time 12 bytes at +0x68) are read
//! from the target.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;

/// 12-byte time value (i32 + u32 + u32, alignment 4). In the target its default is the
/// chrono NaiveDateTime 1970-01-01 00:00:00, built inside or_default (0x4717ed0), not here.
#[derive(Clone, Copy, Default)]
pub struct Time { pub date: i32, pub secs: u32, pub frac: u32 }

/// Per-user record stand-in, 0x74 bytes: two Vecs and seven words, then the time at +0x68.
#[derive(Default)]
pub struct Rec { pub a: Vec<u64>, pub b: [u64; 2], pub c: Vec<u64>, pub d: [u64; 5], pub time: Time }

/// Owner stand-in: the per-user map starts at +0x60 (entries Vec, then the index table at
/// +0x78 and the RandomState keys at +0x98). repr(C) pins that offset.
#[repr(C)]
pub struct Holder { pub pad: [u64; 12], pub users: IndexMap<[u8; 20], Rec> }

impl Holder {
    /// Sets the time on the record of every user in the set, creating default records.
    #[inline(never)]
    pub fn touch(&mut self, users: BTreeSet<[u8; 20]>, time: &Time) {
        users.into_iter().for_each(|u| self.users.entry(u).or_default().time = *time);
    }
}

/// Harness only: a second or_default user keeps Entry::or_default (0x4717ed0) out of line.
#[inline(never)]
pub fn other_entry(m: &mut IndexMap<[u8; 20], Rec>, k: [u8; 20]) -> u64 {
    m.entry(k).or_default().b[0]
}

/// Harness only: a get user keeps the hash and find helpers shared.
#[inline(never)]
pub fn other_get(m: &IndexMap<[u8; 20], Rec>, k: &[u8; 20]) -> u64 {
    m.get(k).map_or(0, |r| r.b[1])
}

/// Harness anchor, not a target function.
pub fn anchor() {
    black_box(Holder::touch as fn(&mut Holder, BTreeSet<[u8; 20]>, &Time));
    black_box(other_entry as fn(&mut IndexMap<[u8; 20], Rec>, [u8; 20]) -> u64);
    black_box(other_get as fn(&IndexMap<[u8; 20], Rec>, &[u8; 20]) -> u64);
}
