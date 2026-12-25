//! Node #115 `0x4351a50`: open votes of one voter in a tracker with two voter kinds that are both 20-byte addresses.
//! The types and the generic counter are copied from RE-011-i3917-bridge-open-vote-counts/probe.rs, whose map crate
//! this packet uses too; only this instance is new.
use vote_map::{Map, SatSum};

pub enum Signer<A, B> {
    First(A),
    Second(B),
}

pub struct Votes<A, B, V> {
    first: Map<A, V>,
    second: Map<B, V>,
}

impl<A: Ord, B: Ord, V> Votes<A, B, V> {
    fn contains(&self, voter: &Signer<A, B>) -> bool {
        match voter {
            Signer::First(a) => self.first.contains_key(a),
            Signer::Second(b) => self.second.contains_key(b),
        }
    }
}

pub enum Status<D> {
    Done(D),
    Open,
}

pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: Map<D, Votes<A, B, V>>,
}

impl<D, A, B, V> Record<D, A, B, V> {
    fn done(&self) -> Option<&D> {
        match &self.status {
            Status::Done(d) => Some(d),
            Status::Open => None,
        }
    }
}

/// Votes of `voter` for a value that its entry has not decided on.
fn open_votes<K, D: Ord, A: Ord, B: Ord, V>(
    records: &Map<K, Record<D, A, B, V>>,
    voter: &Signer<A, B>,
) -> usize {
    records
        .iter()
        .map(|(_, record)| record)
        .map(|record| {
            let decided = record.done();
            record
                .votes
                .iter()
                .filter(|(value, votes)| decided != Some(*value) && votes.contains(voter))
                .count()
        })
        .sat_sum()
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

#[unsafe(no_mangle)]
pub fn count_pair_votes(t: &Map<(), Record<(), Address, Address, ()>>, w: &Signer<Address, Address>) -> usize {
    open_votes(t, w)
}

#[cfg(test)]
mod pair_tests {
    use super::*;

    fn map<K: Ord>(tree: bool, rows: impl Iterator<Item = K>) -> Map<K, ()> {
        let rows = rows.map(|k| (k, ()));
        if tree { Map::Large(rows.collect()) } else { Map::Small(rows.collect()) }
    }

    fn tracker(tree: bool, done: bool, first: &[u8], second: &[u8]) -> Map<(), Record<(), Address, Address, ()>> {
        let of = |ids: &[u8]| map(tree, ids.iter().map(|i| Address([*i; 20])).collect::<Vec<_>>().into_iter());
        let votes = Votes { first: of(first), second: of(second) };
        let status = if done { Status::Done(()) } else { Status::Open };
        let record = Record { status, votes: Map::Small([((), votes)].into()) };
        if tree { Map::Large([((), record)].into()) } else { Map::Small([((), record)].into()) }
    }

    #[test]
    fn layout() {
        assert_eq!(size_of::<((), Record<(), Address, Address, ()>)>(), 40);
        assert_eq!(size_of::<((), Votes<Address, Address, ()>)>(), 64);
        assert_eq!(size_of::<Signer<Address, Address>>(), 21);
    }

    #[test]
    fn each_kind_is_searched_in_its_own_map() {
        for tree in [false, true] {
            let t = tracker(tree, false, &[1, 2], &[3]);
            for (id, first, second) in [(1, 1, 0), (2, 1, 0), (3, 0, 1), (4, 0, 0)] {
                assert_eq!(count_pair_votes(&t, &Signer::First(Address([id; 20]))), first);
                assert_eq!(count_pair_votes(&t, &Signer::Second(Address([id; 20]))), second);
            }
            assert_eq!(count_pair_votes(&tracker(tree, true, &[1], &[1]), &Signer::First(Address([1; 20]))), 0);
        }
        assert_eq!(count_pair_votes(&Map::Small([].into()), &Signer::First(Address([1; 20]))), 0);
    }
}
