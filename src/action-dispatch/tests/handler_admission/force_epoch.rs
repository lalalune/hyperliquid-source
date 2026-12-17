//! Central arm 9. The public recovery pairs use r = s = 1.
use super::*;
use action_dispatch::{
    accounts::AccountState,
    force_epoch::{digest, Epochs, Validator},
};
use node115_staking::snapshot_publication::{Member, Moment, Snapshot};

const VECTORS: &str =
    include_str!("../../../../research/work-items/RE-010-node115-force-epoch/vectors.tsv");
const OLD: u64 = 7;

fn member(epoch_signer: Address, stake: u64) -> Member<Validator> {
    Member {
        signer: USER,
        other: Validator {
            epoch_signer,
            stake,
        },
    }
}

fn history(even: Address, odd: Address) -> Epochs {
    let moment = Moment {
        packed_date: node115_daycount_date::node115_date_from_ce_days(719_163) as i32,
        seconds: 86_399,
        nanos: 789,
    };
    let members = BTreeMap::from([([1; 32], member(even, 2)), ([2; 32], member(odd, 1))]);
    Epochs {
        history: BTreeMap::from([(OLD, Snapshot { members, moment })]),
        active: BTreeMap::from([(
            [3; 32],
            Member {
                signer: signed_vote(86, 0, 0).1,
                other: Validator {
                    epoch_signer: OTHER,
                    stake: 10,
                },
            },
        )]),
        moment,
        period: 3.try_into().unwrap(),
        selected_epoch: OLD,
        next_epoch: 8,
    }
}

fn mainnet() -> Epochs {
    let v: Vec<_> = VECTORS.lines().nth(14).unwrap().split('\t').collect();
    history(address(v[5]), address(v[6]))
}

fn signatures(keys: &[(u8, u8)]) -> Vec<u8> {
    let mut rows = Vec::new();
    for &(key, parity) in keys {
        let mut row = [0; 104];
        row[..32].fill(key);
        row[32] = 1;
        row[64] = 1;
        row[96] = parity;
        row[97..].fill(0xad);
        rows.extend(row);
    }
    rows
}

fn header(count: u64, epoch: u64, nonce: u64) -> [u8; 160] {
    let mut data = bytes(9);
    put(&mut data, 0x20, count);
    put(&mut data, 0x28, epoch);
    put(&mut data, 0x30, nonce);
    data
}

fn run(epochs: &mut Epochs, mode: u8, raw: &[u8], rows: &[u8]) -> Result<u64, DispatchError> {
    let mut accounts = AccountState {
        epochs: Some(epochs.clone()),
        ..Default::default()
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut accounts,
    };
    let context = HandlerContext {
        mode_b9a: mode,
        ..Default::default()
    };
    let mut event = None;
    let result = gate.handle(
        ActionView {
            rows,
            ..ActionView::inline(raw)
        },
        USER,
        &context,
        unexpected,
        |call| {
            assert_eq!((call.original, call.effective), (USER, ALIAS));
            let HandlerArgs::EpochPublished { latest } = call.arguments else {
                panic!("wrong continuation")
            };
            assert_eq!(event.replace(latest), None);
            Err::<(), _>(Rejected(0x9e))
        },
    );
    if result.is_err() {
        assert_eq!(event, None);
        assert_eq!(accounts.epochs.as_ref(), Some(&*epochs));
    }
    assert_eq!(result?, HandlerResult::Success);
    *epochs = accounts.epochs.unwrap();
    Ok(event.unwrap())
}

#[test]
fn public_agent_messages_and_both_parities_are_bound_to_epoch_nonce_and_mode() {
    let mut count = 0;
    for v in VECTORS.lines().skip(1) {
        let v: Vec<_> = v.split('\t').collect();
        let mode = v[0].parse().unwrap();
        let epoch = v[1].parse().unwrap();
        let nonce = v[2].parse().unwrap();
        assert_eq!(
            digest(mode, epoch, nonce),
            std::array::from_fn(|i| hex(&v[4][2 * i..2 * i + 2]) as u8)
        );
        let mut store = history(address(v[5]), address(v[6]));
        store.next_epoch = 0;
        let old = store.moment;
        let rows = signatures(&[(1, 27), (2, 28)]);
        let latest = run(&mut store, mode, &header(2, epoch, nonce), &rows).unwrap();
        assert_eq!(latest, OLD.max(epoch));
        assert_eq!(store.selected_epoch, epoch);
        assert_eq!(store.next_epoch, epoch + 1);
        assert_eq!(store.history[&epoch].moment, old);
        assert_eq!(store.history[&epoch].members, store.active);
        assert_eq!(
            store.moment,
            Moment {
                packed_date: node115_daycount_date::node115_date_from_ce_days(719_164) as i32,
                seconds: 2,
                nanos: 789,
            }
        );
        count += 1;
    }
    assert_eq!(count, 16);
}

#[test]
fn guard_order_and_repeated_key_authentication_precede_strict_quorum() {
    let mut store = mainnet();
    let mut check = |count, epoch, rows: &[(u8, u8)], expected| {
        assert_eq!(
            run(&mut store, 3, &header(count, epoch, 17), &signatures(rows)),
            Err(expected)
        );
    };
    check(10_001, LIMIT, &[], Rejected(0x158));
    check(10_000, LIMIT, &[], Overflow(LIMIT));
    check(1, 7, &[], Rejected(0x9c));
    check(1, 8, &[], InvalidRows);
    check(0, 8, &[], Rejected(0x9d));
    check(1, 9, &[(4, 2)], Rejected(0x7e));
    check(1, 9, &[(4, 0)], Rejected(0x98));
    check(1, 9, &[(1, 1)], Rejected(0x12e));
    check(1, 9, &[(1, 0)], Rejected(0x9d));
    check(2, 9, &[(1, 0), (1, 0)], Rejected(0x9d));
    check(3, 9, &[(1, 0), (2, 1), (1, 1)], Rejected(0x12e));
    check(3, 9, &[(1, 0), (2, 1), (1, 26)], Rejected(0x7e));
    let rows = signatures(&[(1, 0), (2, 1)]);
    assert_eq!(
        run(&mut store, 2, &header(2, 9, 17), &rows),
        Err(Rejected(0x12e))
    );
    assert_eq!(
        run(&mut store, 3, &header(2, 9, 18), &rows),
        Err(Rejected(0x12e))
    );
    assert_eq!(
        run(&mut store, 3, &header(2, 9, 17)[..55], &rows),
        Err(Truncated)
    );
    assert_eq!(run(&mut store, 3, &header(2, 9, 17), &rows), Ok(9));
    assert_eq!(
        run(&mut store, 3, &header(2, 9, 17), &rows),
        Err(Rejected(0x9c))
    );
}

#[test]
fn missing_selected_snapshot_uses_next_and_skips_the_submitted_words() {
    let mut store = mainnet();
    store.history.clear();
    let raw = header(10_001, u64::MAX, u64::MAX);
    assert_eq!(run(&mut store, 3, &raw, &[]), Ok(8));
    assert_eq!((store.selected_epoch, store.next_epoch), (7, 9));
    store.selected_epoch = 0;
    store.next_epoch = u64::MAX;
    assert_eq!(run(&mut store, 3, &raw, &[]), Ok(u64::MAX));
    assert_eq!(
        (store.selected_epoch, store.next_epoch),
        (u64::MAX, u64::MAX)
    );
}

#[test]
fn capped_duration_and_publication_failure_do_not_commit_a_selection() {
    let mut store = mainnet();
    let rows = signatures(&[(1, 0), (2, 1)]);
    let max = Moment {
        packed_date: 0x7fff_d6de,
        seconds: 86_399,
        nanos: 999_999_999,
    };
    store.moment = max;
    assert_eq!(
        run(&mut store, 3, &header(2, 9, 17), &rows),
        Err(Rejected(0x9c))
    );
    store.moment.packed_date = node115_daycount_date::node115_date_from_ce_days(95_745_398) as i32;
    store.period = 86_400.try_into().unwrap();
    assert_eq!(run(&mut store, 3, &header(2, 9, 17), &rows), Ok(9));
    assert_eq!(store.moment, max);
    let mut store = mainnet();
    store.period = u64::MAX.try_into().unwrap();
    assert_eq!(
        run(&mut store, 3, &header(2, 9, 17), &rows),
        Err(Rejected(0x9c))
    );
}

#[test]
fn a_following_digest_vote_uses_the_new_snapshot() {
    let mut store = mainnet();
    assert_eq!(
        run(
            &mut store,
            3,
            &header(2, 9, 17),
            &signatures(&[(1, 0), (2, 1)])
        ),
        Ok(9)
    );
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut AccountState {
            epochs: Some(store),
            ..Default::default()
        },
    };
    let context = HandlerContext {
        now: action_dispatch::set_referrer::Moment::new(719_163, 2, 3),
        ..Default::default()
    };
    deliver_vote(&mut gate, &context, 86, 0, 0).unwrap();
    let sig = gate
        .accounts
        .l1_hash_votes
        .signatures(65_535, [0; 32])
        .unwrap();
    assert!(sig.by_key.contains_key(&[3; 32]));
}
