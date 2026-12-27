use super::*;
use std::mem::{align_of, offset_of, size_of};

fn users(id: u8) -> UserAmount {
    UserAmount {
        user: [id; 20],
        rest: [0xff; 28],
    }
}

fn account() -> Genesis {
    Genesis {
        user: Map::Small(VecDeque::new()),
        token: Map::Large(BTreeMap::new()),
        blacklist: (1..=80).map(|id| [id; 20]).collect(),
    }
}

fn scene(large: bool) -> Spot {
    let pairs = (10..=30).map(|key| (key, account()));
    let genesis = if large {
        Map::Large(pairs.collect())
    } else {
        let mut ring = VecDeque::with_capacity(24);
        // Put the last part of the sorted sequence before the ring head.
        for k in 0..12 {
            ring.push_back((k, account()));
        }
        ring.extend(pairs.take(10));
        ring.drain(..12);
        ring.extend((20..=30).map(|key| (key, account())));
        assert!(!ring.as_slices().1.is_empty());
        Map::Small(ring)
    };
    Spot {
        head: [0; 0x4f0],
        genesis,
    }
}

fn message(r: Result<(), ResultCode>) -> &'static str {
    let Err(ResultCode::Message(msg)) = r else {
        panic!("expected static message")
    };
    msg
}

#[test]
fn layouts() {
    assert_eq!(offset_of!(Spot, genesis), 0x4f0);
    assert_eq!(offset_of!(Genesis, blacklist), 64);
    assert_eq!(size_of::<Genesis>(), 88);
    assert_eq!(size_of::<(usize, Genesis)>(), 96);
    assert_eq!(size_of::<UserAmount>(), 48);
    assert_eq!(size_of::<Result<(), ResultCode>>(), 112);
    assert_eq!(align_of::<Result<(), ResultCode>>(), 16);
}

#[test]
fn limit_precedes_mixing() {
    let s = scene(false);
    let mut batch = vec![([1; 20], true); 1000];
    assert_eq!(validate(&s, 11, &[], &[], Some(&batch)), Ok(()));
    batch.push(([1; 20], false));
    for entries in [&[][..], &[users(1)][..]] {
        assert_eq!(
            message(validate(&s, 11, entries, &[(23, 9)], Some(&batch))),
            "blacklist users to update exceeds 1000"
        );
    }
}

#[test]
fn empty_but_present_batch_excludes_both_balance_lists() {
    let s = scene(true);
    let empty = vec![];
    let msg="cannot update blacklist users when either user_and_wei or existing_token_and_wei is non-empty";
    assert_eq!(validate(&s, 10, &[], &[], Some(&empty)), Ok(()));
    assert_eq!(
        message(validate(&s, 10, &[users(1)], &[], Some(&empty))),
        msg
    );
    assert_eq!(message(validate(&s, 10, &[], &[(1, 0)], Some(&empty))), msg);
}

#[test]
fn search_both_representations_and_reject_any_member() {
    let msg="cannot update token genesis balance for blacklisted user(s), either remove blacklisted user(s) from user_and_wei or remove the relevant user(s) from the blacklist";
    for s in [scene(false), scene(true)] {
        for token in [10, 19, 24, 30] {
            let original = s.genesis.get(&token).unwrap().blacklist.clone();
            for id in [1, 40, 80] {
                let entries = [users(81), users(id), users(0)];
                assert_eq!(message(validate(&s, token, &entries, &[], None)), msg);
            }
            assert_eq!(
                validate(&s, token, &[users(0), users(81)], &[(1, 0)], None),
                Ok(())
            );
            assert_eq!(validate(&s, token, &[], &[(4, 10)], None), Ok(()));
            assert_eq!(s.genesis.get(&token).unwrap().blacklist, original);
        }
        assert_eq!(validate(&s, 31, &[users(1)], &[], None), Ok(()));
    }
}

#[test]
fn compares_all_twenty_bytes_and_skips_empty_blacklist() {
    let mut s = scene(true);
    let mut row = users(2);
    row.user[19] = 3;
    assert_eq!(validate(&s, 20, &[row], &[], None), Ok(()));
    let Map::Large(tree) = &mut s.genesis else {
        unreachable!()
    };
    tree.get_mut(&20).unwrap().blacklist.clear();
    assert_eq!(validate(&s, 20, &[users(2)], &[], None), Ok(()));
}

#[cfg(genesis_vectors)]
#[test]
fn interpreted() {
    use std::io::{self, BufRead};
    fn address(id: u8) -> Address {
        let mut bytes = [id; 20];
        if id == 13 {
            bytes.fill(1);
            bytes[19] = 2;
        }
        if id == 14 {
            bytes.fill(6);
            bytes[0] = 1;
        }
        bytes
    }
    fn world(kind: u8, shape: u8) -> Spot {
        let row = |k| {
            let mut acc = account();
            acc.blacklist = match (k, shape) {
                (10, 1) => [1, 6, 12].into_iter().map(address).collect(),
                (10, 2) => (1..=12).map(address).collect(),
                _ => BTreeSet::new(),
            };
            (k, acc)
        };
        let genesis = match kind {
            0 => {
                let mut q = VecDeque::with_capacity(4);
                q.push_front(row(2));
                q.push_back(row(10));
                q.push_back(row(20));
                assert_eq!(q.as_slices().0.len(), 1);
                Map::Small(q)
            }
            1 => Map::Large([2, 10, 20].into_iter().map(row).collect()),
            2 => Map::Large(
                [2, 4, 6, 8, 10, 12, 20, 21, 22, 24, 26, 28, 30]
                    .into_iter()
                    .map(row)
                    .collect(),
            ),
            _ => unreachable!(),
        };
        Spot {
            head: [0; 0x4f0],
            genesis,
        }
    }
    let worlds: Vec<_> = (0..3)
        .flat_map(|k| (0..3).map(move |s| world(k, s)))
        .collect();
    use spot_clearinghouse::{SpotClearinghouse, SpotClearinghouseError, TokenGenesis};
    let models: Vec<_> = worlds
        .iter()
        .map(|s| {
            let mut model = SpotClearinghouse::new();
            let mut insert = |key: usize, value: &Genesis| {
                model.token_to_genesis.insert(
                    key,
                    TokenGenesis {
                        blacklist_users: value.blacklist.clone(),
                        ..TokenGenesis::default()
                    },
                );
            };
            match &s.genesis {
                Map::Small(ring) => ring.iter().for_each(|(k, v)| insert(*k, v)),
                Map::Large(tree) => tree.iter().for_each(|(k, v)| insert(*k, v)),
            }
            model
        })
        .collect();
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<_> = line.split_whitespace().collect();
        let index = v[0].parse::<usize>().unwrap() * 3 + v[1].parse::<usize>().unwrap();
        let token = v[2].parse().unwrap();
        let rows: Vec<_> = v[3]
            .split(',')
            .filter(|s| *s != "-")
            .enumerate()
            .map(|(j, s)| UserAmount {
                user: address(s.parse().unwrap()),
                rest: [0x55 + j as u8; 28],
            })
            .collect();
        let existing: &[(usize, u64)] = if v[4] == "1" { &[(10, 9)] } else { &[] };
        let batch = (v[5] != "None").then(|| vec![([7; 20], true); v[5].parse().unwrap()]);
        let result = validate(&worlds[index], token, &rows, existing, batch.as_ref());
        let amounts: Vec<_> = rows.iter().map(|r| (r.user, u64::MAX)).collect();
        let actual = models[index].validate_token_genesis_update(
            token,
            &amounts,
            existing,
            batch.as_deref(),
        );
        let expected = match &result {
            Ok(()) => Ok(()),
            Err(ResultCode::Message(msg)) => {
                Err(SpotClearinghouseError::GenesisUpdateRejected(msg))
            }
            _ => panic!("unexpected error for {line}"),
        };
        assert_eq!(actual, expected, "{line}");
        let status = match result {
            Ok(()) => "ok",
            Err(ResultCode::Message("blacklist users to update exceeds 1000")) => "limit",
            Err(ResultCode::Message("cannot update blacklist users when either user_and_wei or existing_token_and_wei is non-empty")) => "mixed",
            Err(ResultCode::Message("cannot update token genesis balance for blacklisted user(s), either remove blacklisted user(s) from user_and_wei or remove the relevant user(s) from the blacklist")) => "member",
            _ => panic!("unexpected result for {line}"),
        };
        assert_eq!(status, v[6], "{line}");
        count += 1;
    }
    assert_eq!(count, 5850);
}
