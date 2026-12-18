type FinalVotes = Tracker<WithdrawKey, Digest, Digest, NoVoter, (), ()>;

#[no_mangle]
#[inline(never)]
fn a368c5b0(
    tracker: &mut FinalVotes,
    key: WithdrawKey,
    value: Digest,
    signer: Signers<Digest, NoVoter>,
    sets: &Sets,
) -> Option<(Votes<Digest, NoVoter, ()>, Digest)> {
    tracker.add(key, value, signer, &(), sets, &())
}

#[cfg(test)]
mod finalized_tests {
    use super::*;

    fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> L1Map<K, V> {
        if tree {
            L1Map::Large(rows.into_iter().collect())
        } else {
            L1Map::Small(rows.into_iter().collect())
        }
    }

    fn key(nonce: u64) -> WithdrawKey {
        WithdrawKey { user: Address([7; 20]), nonce }
    }

    fn votes(tree: bool, voter: u8) -> Votes<Digest, NoVoter, ()> {
        Votes {
            first: map(tree, vec![(Digest([voter; 32]), ())]),
            second: L1Map::default(),
        }
    }

    #[test]
    fn only_the_decided_value_is_exempt() {
        let mut last = [1; 32];
        last[31] = 2;
        let decided = Digest([1; 32]);
        for outer in [false, true] {
            for inner in [false, true] {
                for voters in [false, true] {
                    let mut record = Record::default();
                    record.status = Status::Done(decided);
                    record.votes = map(inner, vec![
                        (decided, votes(voters, 9)),
                        (Digest(last), votes(voters, 9)),
                        (Digest([3; 32]), votes(voters, 9)),
                        (Digest([4; 32]), votes(voters, 8)),
                    ]);
                    let records = map(outer, vec![(key(1), record)]);
                    for (v, want) in [(9, 2), (8, 1), (7, 0)] {
                        assert_eq!(tally::count(&records, &Signer::First(Digest([v; 32]))), want);
                    }
                }
            }
        }
    }

    #[test]
    fn count_limit_and_bounded_keys() {
        for n in [0, 9, 10, 11, 1100, 1101, 2199, 2200] {
            let rows = (0..n).map(|i| {
                let mut record = Record::default();
                record.votes = map(false, vec![(Digest([0; 32]), votes(false, 9))]);
                (key(i), record)
            });
            let records = map(n > 64, rows.collect());
            let count = tally::count(&records, &Signer::First(Digest([9; 32])));
            assert_eq!(count, n as usize);
            assert_eq!(count >= MAX, n == 2200);
            let keys: Vec<_> = records.iter().take(10).map(|(k, _)| k).collect();
            assert_eq!(keys.len(), n.min(10) as usize);
            assert!(keys.iter().enumerate().all(|(i, k)| k.nonce == i as u64));
            assert_eq!(records.len() * 2 > MAX, n > 1100);
        }
    }
}
