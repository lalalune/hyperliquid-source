//! Node #115 `0x4352850`, `0x4353290` and `0x4353610`: how many undecided
//! votes one voter has in a tracker.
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}
#[derive(Clone, Copy)]
pub struct Signature(pub [u64; 9]);
#[derive(Clone, Copy)]
pub struct Time(pub [u32; 3]);

type Records<K, A, V> = Map<K, Record<(), A, NoVoter, V>>;

#[unsafe(no_mangle)]
pub fn count_epoch_votes(t: &Records<u64, Digest, ()>, w: &Signer<Digest, NoVoter>) -> usize {
    open_votes(t, w)
}

#[unsafe(no_mangle)]
pub fn count_epoch_signatures(t: &Records<u64, Digest, Signature>, w: &Signer<Digest, NoVoter>) -> usize {
    open_votes(t, w)
}

#[unsafe(no_mangle)]
pub fn count_jail_votes(t: &Records<Address, Address, Time>, w: &Signer<Address, NoVoter>) -> usize {
    open_votes(t, w)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> Map<K, V> {
        if tree {
            Map::Large(rows.into_iter().collect())
        } else {
            Map::Small(rows.into_iter().collect())
        }
    }

    fn record<A: Ord + Copy, V: Copy>(tree: bool, done: bool, voters: &[A], v: V) -> Record<(), A, NoVoter, V> {
        let first = map(tree, voters.iter().map(|a| (*a, v)).collect());
        let votes = Votes { first, second: map(false, vec![]) };
        let status = if done { Status::Done(()) } else { Status::Open };
        Record { status, votes: map(tree, vec![((), votes)]) }
    }

    #[test]
    fn layout() {
        assert_eq!(size_of::<(u64, Record<(), Digest, NoVoter, ()>)>(), 48);
        assert_eq!(size_of::<(Address, Record<(), Address, NoVoter, Time>)>(), 64);
        assert_eq!(size_of::<((), Votes<Digest, NoVoter, Signature>)>(), 64);
    }

    #[test]
    fn only_open_votes_of_the_voter_count() {
        let (a, b, c) = (Digest([1; 32]), Digest([2; 32]), Digest([3; 32]));
        for outer in [false, true] {
            for inner in [false, true] {
                let rows = |i| match i {
                    0 => record(inner, false, &[a, b], ()),
                    1 => record(inner, true, &[a, b], ()),
                    2 => record(inner, false, &[a], ()),
                    _ => record(inner, false, &[], ()),
                };
                let t = map(outer, (0..4).map(|i| (i, rows(i))).collect());
                for (voter, want) in [(a, 2), (b, 1), (c, 0)] {
                    assert_eq!(count_epoch_votes(&t, &Signer::First(voter)), want);
                }
            }
        }
        assert_eq!(count_epoch_votes(&map(false, vec![]), &Signer::First(a)), 0);
    }

    #[test]
    fn other_instances() {
        let (a, x) = (Digest([1; 32]), Address([7; 20]));
        for tree in [false, true] {
            let signed = |i| record(tree, i % 3 == 0, &[a], Signature([i; 9]));
            let t = map(tree, (0..9).map(|i| (i, signed(i))).collect());
            assert_eq!(count_epoch_signatures(&t, &Signer::First(a)), 6);
            let jail = |i: u8| record(tree, i == 0, &[x], Time([1; 3]));
            let t = map(tree, (0..5).map(|i| (Address([i; 20]), jail(i))).collect());
            assert_eq!(count_jail_votes(&t, &Signer::First(x)), 4);
            assert_eq!(count_jail_votes(&t, &Signer::First(Address([1; 20]))), 0);
        }
    }

    #[test]
    fn sum_stays_at_the_maximum() {
        assert_eq!([usize::MAX, 1, 5].into_iter().sat_sum(), usize::MAX);
        assert_eq!([2, 3].into_iter().sat_sum(), 5);
    }
}
