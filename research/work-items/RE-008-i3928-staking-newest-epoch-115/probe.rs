#![allow(dead_code)]
//! RE-008-i3928-staking-newest-epoch-115 probe. Names are ours.
//! newest_epoch is the #115 function 0x36c8780: the largest key of the staking snapshot
//! history (L1Map<u64, Snapshot>, 0x38-byte rows). Snapshot is a 48-byte layout stand-in;
//! its fields are never read here. The users module is a build device only: eight more
//! BTreeMap<u64, Snapshot> range users put the B-tree Iter::next, init_front and next_kv
//! instances in one codegen unit, as in #115 (README, layout control).
use base::L1Map;

pub struct Snapshot(pub [u64; 6]);

#[unsafe(no_mangle)]
pub fn newest_epoch(history: &L1Map<u64, Snapshot>) -> Option<u64> {
    history.iter().map(|(k, _)| k).max().copied()
}

pub mod users {
    use std::collections::BTreeMap;
    pub fn user_0(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[0]).sum::<u64>() }
    pub fn user_1(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[1]).sum::<u64>() }
    pub fn user_2(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[2]).sum::<u64>() }
    pub fn user_3(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[3]).sum::<u64>() }
    pub fn user_4(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[4]).sum::<u64>() }
    pub fn user_5(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[5]).sum::<u64>() }
    pub fn user_6(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[0]).sum::<u64>() }
    pub fn user_7(m: &BTreeMap<u64, super::Snapshot>, a: u64) -> u64 { m.range(a..).map(|(k, v)| *k ^ v.0[1]).sum::<u64>() }
}
