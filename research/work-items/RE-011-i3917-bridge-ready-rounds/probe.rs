//! The search for vote rounds that became ready, at 0x36879a0.
use std::collections::BTreeSet;
use vote_map::{Address, Digest, Map, Ready, ReadyRound, Round, Signer};

/// Allocation through the jemalloc entry points of the node.
#[cfg(not(test))]
mod heap {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    #[inline(always)]
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            match flags(layout) {
                0 => unsafe { _rjem_malloc(layout.size()) },
                f => unsafe { _rjem_mallocx(layout.size(), f) },
            }
        }
        #[inline]
        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(at, layout.size(), flags(layout)) }
        }
    }
    #[global_allocator]
    static HEAP: Jemalloc = Jemalloc;
}

/// The voters of one value.
pub struct Votes<A, B, V> {
    first: Map<A, V>,
    second: Map<B, V>,
}
pub enum Status<D> {
    Done(D),
    Open,
}
pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: Map<D, Votes<A, B, V>>,
}
impl<D: Clone, A, B, V> Record<D, A, B, V> {
    fn decided(&self) -> Option<D> {
        match &self.status {
            Status::Done(value) => Some(value.clone()),
            Status::Open => None,
        }
    }
}
/// The first three words are not read here.
#[repr(C)]
pub struct Tracker<K, D, A, B, V, R> {
    head: [u64; 3],
    entries: Map<K, Record<D, A, B, V>>,
    rule: R,
}

/// Decides whether a set of voters is enough.
pub trait Quorum<S, R> {
    fn reached(&self, rule: &R, voters: &BTreeSet<S>) -> bool;
}

fn rows<K, V>(map: &Map<K, V>) -> impl Iterator<Item = (&K, &V)> {
    map.iter().map(|row| row)
}
fn rows_mut<K, V>(map: &mut Map<K, V>) -> impl Iterator<Item = (&K, &mut V)> {
    map.iter_mut().map(|row| row)
}
fn voters<S: Ord + Copy, V>(map: &Map<S, V>) -> BTreeSet<S> {
    map.iter().map(|(voter, _)| *voter).collect()
}
/// Both rules must hold. The second set is only collected if the first passes.
fn both_reached<A: Ord + Copy, B: Ord + Copy, V, R>(
    first: &Map<A, V>,
    second: &Map<B, V>,
    first_quorum: &impl Quorum<A, R>,
    rule: &R,
    second_quorum: &impl Quorum<B, R>,
) -> bool {
    first_quorum.reached(rule, &voters(first)) && second_quorum.reached(rule, &voters(second))
}

impl<K: Clone, D: Clone, A: Ord + Copy, B: Ord + Copy, V: Clone, R> Tracker<K, D, A, B, V, R> {
    /// Checks each open entry again. The first value with both quorums closes
    /// its entry. Returns the closed entries in key order.
    pub fn ready(
        &mut self,
        first_quorum: &impl Quorum<A, R>,
        second_quorum: &impl Quorum<B, R>,
    ) -> Vec<Ready<K, D, A, B, V>> {
        let mut ready = Vec::new();
        for (key, record) in rows_mut(&mut self.entries) {
            let key = key.clone();
            if record.decided().is_some() {
                continue;
            }
            for (value, votes) in rows(&record.votes) {
                if both_reached(&votes.first, &votes.second, first_quorum, &self.rule, second_quorum) {
                    let decided = value.clone();
                    record.status = Status::Done(decided);
                    let decided = value.clone();
                    // The moves through a block and an `Option` leave the
                    // stack copies of the target.
                    let row = (
                        {
                            let first = votes.first.clone();
                            first
                        },
                        Some(votes.second.clone()).unwrap(),
                        decided,
                    );
                    ready.push((key, row));
                    break;
                }
            }
        }
        ready
    }
}

/// The part of the set that must have voted. Zero accepts every set.
pub struct Share(pub f64);
impl Quorum<Address, Share> for &BTreeSet<Address> {
    fn reached(&self, rule: &Share, voters: &BTreeSet<Address>) -> bool {
        share_reached(rule, self, voters)
    }
}
fn share_reached(rule: &Share, all: &&BTreeSet<Address>, voters: &BTreeSet<Address>) -> bool {
    rule.0 == 0.0
        || voters.iter().copied().map(|voter| all.contains(&voter) as usize).sum::<usize>() as f64
            > rule.0 * all.len() as f64
}

/// The stake table. The epoch at +0x58 selects one of its rounds.
#[repr(C)]
pub struct Stakes {
    head: [u64; 11],
    epoch: u64,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn stake_of(stakes: &Stakes, epoch: u64, signer: &Signer) -> u64;
}
/// Stand-in for the tests: each signer has the stake in its first byte.
#[cfg(test)]
fn stake_of(_: &Stakes, _: u64, signer: &Signer) -> u64 {
    signer.0[0] as u64
}
/// Stand-in for the stake quorum 0x36c7f70, which has its own packet. Only the
/// call to it is compared. The first word is the total stake here.
#[inline(never)]
fn stake_quorum(stakes: &Stakes, epoch: u64, signers: &BTreeSet<Signer>) -> bool {
    let mut stake = 0u64;
    for signer in signers {
        stake += stake_of(stakes, epoch, signer);
    }
    stake * 3 > stakes.head[0] * 2
}
impl Quorum<Signer, Share> for Stakes {
    #[inline]
    fn reached(&self, _: &Share, signers: &BTreeSet<Signer>) -> bool {
        stake_quorum(self, self.epoch, signers)
    }
}

type RoundTracker = Tracker<Round, Digest, Signer, Address, (), Share>;
type ReadyRounds = fn(&mut RoundTracker, &Stakes, &&'static BTreeSet<Address>) -> Vec<ReadyRound>;
#[unsafe(no_mangle)]
pub static READY_ROUNDS: ReadyRounds = RoundTracker::ready;

/// A second user of `BTreeSet<Address>::into_iter`. With it, the step of that
/// iterator stays a call (0x39094e0), as in the target. It is not compared.
#[unsafe(no_mangle)]
pub fn each_address(set: BTreeSet<Address>, visit: fn(Address)) {
    for address in set {
        visit(address)
    }
}
/// A second user of the drop glue of the inner row. With it, that glue stays a
/// call (0x36d69c0), as in the target. It is not compared.
#[unsafe(no_mangle)]
pub fn release(row: (Map<Signer, ()>, Map<Address, ()>, Digest)) {
    drop(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Entry = Record<Digest, Signer, Address, ()>;
    /// A value with its signers and its addresses.
    type Value<'a> = (u64, &'a [u8], &'a [u8]);

    fn map<K: Ord>(tree: bool, ids: &[u8], key: fn(u8) -> K) -> Map<K, ()> {
        let rows = ids.iter().map(|id| (key(*id), ()));
        if tree { Map::Tree(rows.collect()) } else { Map::Flat(rows.collect()) }
    }
    /// All cases run with both map forms.
    fn tracker(tree: bool, rule: f64, rounds: &[(u64, Option<u64>, &[Value])]) -> RoundTracker {
        let rows = rounds.iter().map(|(round, done, values)| {
            let votes = values.iter().map(|(value, first, second)| {
                let first = map(tree, first, |id| Signer([id; 32]));
                let second = map(tree, second, |id| Address([id; 20]));
                (Digest([*value; 4]), Votes { first, second })
            });
            let votes = if tree { Map::Tree(votes.collect()) } else { Map::Flat(votes.collect()) };
            let status = done.map_or(Status::Open, |value| Status::Done(Digest([value; 4])));
            (Round([*round; 8]), Record { status, votes })
        });
        let entries = if tree { Map::Tree(rows.collect()) } else { Map::Flat(rows.collect()) };
        Tracker { head: [0; 3], entries, rule: Share(rule) }
    }
    fn check(tracker: &mut RoundTracker, total: u64, all: &[u8]) -> Vec<(u64, u64, usize, usize)> {
        let all = Box::leak(Box::new(all.iter().map(|id| Address([*id; 20])).collect()));
        let ready = READY_ROUNDS(tracker, &Stakes { head: [total; 11], epoch: 0 }, &&*all);
        ready.iter().map(|(round, (first, second, value))| {
            (round.0[7], value.0[3], first.iter().count(), second.iter().count())
        }).collect()
    }

    #[test]
    fn layout_matches_the_observed_offsets() {
        assert_eq!((size_of::<Entry>(), std::mem::offset_of!(Entry, votes)), (0x48, 0x28));
        assert_eq!(size_of::<(Round, Entry)>(), 0x88);
        assert_eq!(size_of::<(Digest, Votes<Signer, Address, ()>)>(), 0x60);
        assert_eq!(std::mem::offset_of!(RoundTracker, entries), 0x18);
        assert_eq!(std::mem::offset_of!(RoundTracker, rule), 0x38);
        assert_eq!(std::mem::offset_of!(Stakes, epoch), 0x58);
        assert_eq!(size_of::<ReadyRound>(), 0xa0);
    }

    #[test]
    fn the_first_value_with_both_quorums_closes_each_open_round_once() {
        for tree in [false, true] {
            let mut votes = tracker(tree, 0.5, &[
                (1, None, &[(5, &[1], &[1, 2, 3]), (6, &[30, 40], &[1, 2, 3]), (7, &[30, 41], &[1, 2, 3])]),
                (2, Some(9), &[(6, &[30, 40], &[1, 2, 3])]),
                (3, None, &[(8, &[90], &[2, 3, 4])]),
                (4, None, &[]),
            ]);
            assert_eq!(check(&mut votes, 100, &[1, 2, 3, 4]), [(1, 6, 2, 3), (3, 8, 1, 3)]);
            assert!(check(&mut votes, 100, &[1, 2, 3, 4]).is_empty());
        }
    }

    #[test]
    fn both_quorums_are_strict() {
        for tree in [false, true] {
            let open: &[(u64, Option<u64>, &[Value])] = &[(1, None, &[(5, &[60], &[1, 2])])];
            assert!(check(&mut tracker(tree, 0.5, open), 90, &[1, 2, 3]).is_empty());
            assert!(check(&mut tracker(tree, 0.5, open), 89, &[1, 2, 3, 4]).is_empty());
            assert!(check(&mut tracker(tree, 0.5, open), 89, &[3, 4]).is_empty());
            assert_eq!(check(&mut tracker(tree, 0.5, open), 89, &[1, 2, 3]), [(1, 5, 1, 2)]);
        }
    }

    #[test]
    fn a_zero_share_accepts_every_address_set() {
        for tree in [false, true] {
            let open: &[(u64, Option<u64>, &[Value])] = &[(1, None, &[(5, &[9], &[])])];
            assert_eq!(check(&mut tracker(tree, -0.0, open), 9, &[1]), [(1, 5, 1, 0)]);
            assert!(check(&mut tracker(tree, 0.1, open), 9, &[]).is_empty());
            assert!(check(&mut tracker(tree, f64::NAN, open), 9, &[1]).is_empty());
        }
    }
}
