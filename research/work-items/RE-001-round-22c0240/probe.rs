#![allow(dead_code)]
use base_types::Digest;
use vote_ordering::action::{Address, VoteGlobalAction};
mod l1_map;

use l1_map::L1Map;
use std::collections::BTreeSet;
type V = VoteGlobalAction;
type Members = BTreeSet<Address>;
type MemberBag = L1Map<Address, ()>;
struct Votes {
    validators: L1Map<Digest, ()>,
    owners: MemberBag,
}
struct Round {
    chosen: Option<V>,
    ballots: L1Map<V, Votes>,
}
#[repr(C)]
pub struct Tracker {
    prefix: [u64; 3],
    rounds: L1Map<(), Round>,
}
pub enum Win {
    Absent,
    Present(Members),
    Unknown,
}
impl Round {
    #[inline(always)]
    fn winners(&self) -> Win {
        let Some(k) = self.chosen.as_ref() else {
            return Win::Absent;
        };
        let Some(v) = self.ballots.get(k) else {
            return Win::Absent;
        };
        let set = v.owners.iter().map(|(a, _)| a).cloned().collect();
        Win::Present(set)
    }
}
#[inline(never)]
pub fn clear_votes(t: &mut Tracker) -> Win {
    let key = ();
    let Some(r) = t.rounds.remove(&key) else {
        return Win::Absent;
    };
    let result = r.winners();
    let moved = r;
    drop(moved.winners());
    result
}
const _: () = assert!(size_of::<Round>() == 272 && size_of::<V>() == 240);
#[inline(never)]
fn digest_keys(v: &Votes) -> BTreeSet<Digest> {
    v.validators.iter().map(|(k, _)| k).cloned().collect()
}
fn main() {
    std::hint::black_box(digest_keys as *const ());
    std::hint::black_box(<[V]>::sort as *const ());
    std::hint::black_box(<[Address]>::sort as *const ());
    std::hint::black_box(Vec::<u64>::reserve as *const ());
    std::hint::black_box(clear_votes as fn(&mut Tracker) -> Win);
    vote_ordering::keep();
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
