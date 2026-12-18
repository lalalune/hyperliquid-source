use super::*;

fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> L1Map<K, V> {
    if tree { L1Map::Large(rows.into_iter().collect()) }
    else { L1Map::Small(rows.into_iter().collect()) }
}
fn record(tree: bool, decided: bool) -> Record<Payload, Digest, NoVoter, Signature> {
    let payload = |user, usd| Payload { user: Address([user; 20]), usd };
    let votes = |signer| Votes {
        first: map(tree, vec![(Digest([signer; 32]), Signature([0; 9]))]),
        second: L1Map::default(),
    };
    Record {
        status: if decided { Status::Done(payload(1, 7)) } else { Status::Open },
        votes: map(tree, vec![
            (payload(1, 7), votes(8)), // exact decided value
            (payload(1, 8), votes(8)), // amount differs
            (payload(2, 7), votes(8)), // address differs
            (payload(3, 7), votes(9)), // different signer
        ]),
    }
}

#[test]
fn full_payload_equality_and_voter_membership_on_all_backings() {
    for outer in [false, true] {
        for inner in [false, true] {
            for decided in [false, true] {
                let m = map(outer, vec![(WithdrawKey { user: Address([1;20]), nonce: 0 }, record(inner, decided))]);
                assert_eq!(tally::count(&m, &Signer::First(Digest([8;32]))), if decided {2} else {3});
                assert_eq!(tally::count(&m, &Signer::First(Digest([9;32]))), 1);
                assert_eq!(tally::count(&m, &Signer::First(Digest([0;32]))), 0);
            }
        }
    }
}

#[test]
fn empty_and_multiple_entries() {
    for tree in [false, true] {
        let empty: L1Map<WithdrawKey, Record<Payload, Digest, NoVoter, Signature>> = map(tree, vec![]);
        assert_eq!(tally::count(&empty, &Signer::First(Digest([8;32]))), 0);
        let m = map(tree, vec![
            (WithdrawKey { user: Address([1;20]), nonce: 0 }, record(tree, true)),
            (WithdrawKey { user: Address([2;20]), nonce: 0 }, record(tree, false)),
        ]);
        assert_eq!(tally::count(&m, &Signer::First(Digest([8;32]))), 5);
    }
}

#[test]
fn saturating_entry_total_boundaries() {
    assert_eq!([0usize, usize::MAX].into_iter().sat_sum(), usize::MAX);
    assert_eq!([usize::MAX - 1, 1].into_iter().sat_sum(), usize::MAX);
    assert_eq!([usize::MAX - 1, 2, 5].into_iter().sat_sum(), usize::MAX);
}
