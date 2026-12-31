use super::*;
fn addr(i: u8) -> Address {
    let mut k = [7; 20];
    k[19] = i;
    k
}
fn signature(seed: u8) -> Signature {
    Signature {
        r: [seed as u64; 4],
        s: [12; 4],
        v: seed,
    }
}
fn map<T>(mut pairs: Vec<(Address, T)>, tree: bool) -> L1Map<Address, T> {
    if tree {
        return L1Map::Large(pairs.into_iter().collect());
    }
    let mut d = std::collections::VecDeque::with_capacity(pairs.len());
    let second = pairs.split_off(pairs.len() / 2);
    d.extend(second);
    for row in pairs.into_iter().rev() {
        d.push_front(row)
    }
    if d.len() > 1 {
        assert!(!d.as_slices().1.is_empty());
    }
    L1Map::Small(d)
}
fn cert(n: u64, tree: bool) -> Qc {
    Qc {
        word20: 70,
        word28: 2,
        word30: n,
        word38: 9,
        word40: 10,
        digest: [11; 32],
        signatures: map(vec![(addr(1), signature(1)), (addr(3), signature(3))], tree),
    }
}
fn timeout(i: u8, remote: u64, n: u64, tree: bool) -> Timeout {
    Signed {
        signature: signature(i),
        body: TimeoutBody {
            address: addr(i),
            context_a: 8,
            context_b: 11,
            round: remote,
            high_qc: cert(n, tree),
        },
    }
}
fn state(
    count: u8,
    t: bool,
    seen_tree: bool,
    old: u64,
    round: u64,
    who: u8,
    verdict: u64,
) -> State {
    let rows = (0..count)
        .map(|i| (addr(i * 2), timeout(i * 2, 50, 5, false)))
        .collect();
    let tracked = if old == 0 {
        vec![]
    } else {
        vec![(addr(who), old)]
    };
    let mut script = [0; 18];
    script[0] = verdict & 1;
    script[2] = verdict >> 1;
    State {
        prefix: [0; 228],
        high_qc: cert(4, false),
        validators: Book {
            script,
            timeouts: map(rows, t),
            gap: [0; 42],
            seen: map(tracked, seen_tree),
            tail: [0; 39],
        },
        round,
    }
}
#[test]
fn matrix() {
    let mut cases = 0;
    let mut branches = [0; 5];
    for count in [1, 31, 32, 63, 64] {
        for mode in 0..8 {
            for who in [0, 1] {
                for qc in [4, 5, 6, 10, u64::MAX - 1] {
                    for prior in [0, 8, u64::MAX] {
                        for remote in [7, 10, u64::MAX] {
                            if remote <= qc {
                                continue;
                            }
                            for verdict in 0..4 {
                                let tree = mode & 1 != 0;
                                let mut s =
                                    state(count, tree, mode & 2 != 0, prior, 10, who, verdict);
                                let input = timeout(who, remote, qc, mode & 4 != 0);
                                let ignored = who == 0 && qc <= 5;
                                let rejected = !ignored && verdict & 1 != 0;
                                let processed = !ignored && !rejected;
                                let advanced = processed && qc >= 10;
                                let stored = processed && !advanced;
                                let result = receive(&mut s, input);
                                let tag = match result {
                                    Ok(()) => 0,
                                    Err(Error::V04) => 1,
                                    Err(Error::V05) => 2,
                                    _ => panic!(),
                                };
                                let expected = if rejected {
                                    1
                                } else if stored && verdict & 2 != 0 {
                                    2
                                } else {
                                    0
                                };
                                assert_eq!(tag, expected);
                                branches[if ignored {
                                    0
                                } else if rejected {
                                    1
                                } else if advanced {
                                    2
                                } else if tag == 2 {
                                    3
                                } else {
                                    4
                                }] += 1;
                                assert_eq!(s.validators.script[1], u64::from(stored));
                                assert_eq!(s.round, if advanced { qc + 1 } else { 10 });
                                assert_eq!(s.high_qc.word30, if processed { 4.max(qc) } else { 4 });
                                if processed && qc > 4 {
                                    assert_eq!(s.high_qc.signatures.is_large(), mode & 4 != 0);
                                }
                                let tracked = s.validators.seen.get(&addr(who)).copied();
                                let want = if stored {
                                    Some(prior.max(remote.min(10)))
                                } else {
                                    (prior > 0).then_some(prior)
                                };
                                assert_eq!(tracked, want);
                                let book = &s.validators.timeouts;
                                if advanced {
                                    assert_eq!(book.len(), 0);
                                } else {
                                    let mut keys: Vec<_> =
                                        (0..count).map(|i| addr(i * 2)).collect();
                                    if stored && who == 1 {
                                        keys.push(addr(1));
                                        keys.sort();
                                    }
                                    assert_eq!(
                                        book.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
                                        keys
                                    );
                                    assert_eq!(
                                        book.is_large(),
                                        if !stored {
                                            tree
                                        } else if tree {
                                            count >= 32
                                        } else {
                                            count >= 64 && who == 1
                                        }
                                    );
                                    for (k, v) in book.iter() {
                                        assert_eq!(v.body.address, *k);
                                        if *k == addr(who) && stored {
                                            assert_eq!(
                                                (v.body.round, v.body.high_qc.word30),
                                                (remote, qc)
                                            );
                                            assert_eq!(
                                                v.body.high_qc.signatures.is_large(),
                                                mode & 4 != 0
                                            );
                                        } else {
                                            assert_eq!(
                                                (v.body.round, v.body.high_qc.word30),
                                                (50, 5)
                                            );
                                        }
                                    }
                                }
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    println!("checked {cases} cases {branches:?}");
    assert_eq!(cases, 10560);
}
#[test]
fn large_seen_and_unsigned_edges() {
    let mut count = 0;
    for old in [0, 1, (1 << 63) - 1, 1 << 63, u64::MAX] {
        for local in [9, 1 << 63, u64::MAX] {
            for remote in [8, 1 << 63, u64::MAX] {
                for n in [31, 32, 63, 64] {
                    for tree in [false, true] {
                        for who in [0, 1] {
                            let mut s = state(1, false, false, 0, local, who, 0);
                            s.validators.seen =
                                map((0..n).map(|i| (addr(2 * i), old)).collect(), tree);
                            assert!(receive(&mut s, timeout(who, remote, 6, false)).is_ok());
                            let stored = s.validators.seen.get(&addr(who)).copied().unwrap();
                            assert_eq!(
                                stored,
                                if who == 0 {
                                    old.max(local.min(remote))
                                } else {
                                    local.min(remote)
                                }
                            );
                            assert_eq!(s.validators.seen.len(), n as usize + usize::from(who == 1));
                            assert_eq!(
                                s.validators.seen.is_large(),
                                if tree { n >= 32 } else { n == 64 && who == 1 }
                            );
                            assert_eq!(
                                s.validators.timeouts.get(&addr(who)).unwrap().body.round,
                                remote
                            );
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 720);
}
