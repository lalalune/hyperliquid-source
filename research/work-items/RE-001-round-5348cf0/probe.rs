#![allow(dead_code)]
use vote_ordering::{action, action::VoteGlobalAction, keep};
mod l1_map;
use action::Address;
use l1_map::L1Map;
use std::collections::BTreeSet;
type V = VoteGlobalAction;
type Members = BTreeSet<Address>;
type MemberBag = L1Map<Address, ()>;
struct Votes {
    prefix: [u64; 4],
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
pub fn other_users() {
    std::hint::black_box(
        L1Map::<(), Round>::remove as fn(&mut L1Map<(), Round>, &()) -> Option<Round>,
    );
    std::hint::black_box(drop::<Round> as fn(Round));
    std::hint::black_box(drop::<Members> as fn(Members));
}
pub fn use_maps(t: &mut Tracker) {
    let Some(first) = t.rounds.remove(&()) else {
        return;
    };
    std::hint::black_box(first.winners());
    std::hint::black_box(t.rounds.remove(&()));
}
fn main() {
    std::hint::black_box(clear_votes as fn(&mut Tracker) -> Win);
    std::hint::black_box(use_maps as fn(&mut Tracker));
    other_users();
    keep();
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
