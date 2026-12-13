use exchange::{
    action_wire::user::nested::global::GlobalVote as V,
    assets::SpotTokenMeta,
    end_block::{EndBlockCheck, EndBlockInput, EndBlockRoute, SystemSend},
    global_actions::GlobalActionError::{self, DivisionByZero, Rejected},
    global_vote::listed_addresses,
    orchestrator::Exchange,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn apply(ex: &mut Exchange, action: V<'_>) -> Result<(), GlobalActionError> {
    ex.apply_global(0, &action, |_| panic!("unexpected name lookup"))
}

fn snapshot() -> SnapshotStore {
    let mut store = SnapshotStore::new(11);
    store.insert_snapshot(EpochSnapshot {
        epoch: 11,
        entries: vec![ValidatorEntry {
            signer: [1; 20],
            key: [1; 32],
            stake: 1,
            hot_address: [0; 20],
        }],
    });
    store
}

#[test]
fn selected_action_reuses_both_outcome_fields_independently() {
    let mut ex = Exchange::new();
    let store = snapshot();
    let address = [11; 20];
    ex.outcome.record_status(0, Some(address), |_, _| {});
    let action = V::KK(false);
    assert_eq!(
        ex.vote_global_action(3, &store, [1; 20], &action, |_| panic!()),
        Ok(false)
    );
    assert!(ex.outcome.flagged);
    assert_eq!(
        ex.vote_global_action(3, &store, listed_addresses(3)[0], &action, |_| panic!()),
        Ok(true)
    );
    assert!(!ex.outcome.flagged);
    assert!(ex.outcome.affected.contains(&address));
    for action in [
        V::A((address, false)),
        V::A(([0; 20], true)),
        V::A(([0; 20], true)),
    ] {
        apply(&mut ex, action).unwrap();
    }
    assert_eq!(ex.outcome.affected, [[0; 20]].into());
    assert!(!ex.outcome.flagged);
    apply(&mut ex, V::VV(true)).unwrap();
    assert!(ex.global_settings.upper_vv);
    assert!(!ex.outcome.flagged);
}

#[test]
fn chain_rejection_precedes_limits_and_failed_selection_does_not_restore_votes() {
    let mut ex = Exchange::new();
    let store = snapshot();
    let action = V::mm(u64::MAX);
    assert_eq!(
        ex.vote_global_action(3, &store, [1; 20], &action, |_| panic!()),
        Ok(false)
    );
    let error = ex
        .vote_global_action(3, &store, listed_addresses(3)[1], &action, |_| panic!())
        .unwrap_err();
    assert_eq!(error.status(), Some(0x91));
    assert!(ex.global_votes.is_empty());
    for (v, code) in [(99, 0x151), (300_001, 0x151), (LIMIT, 0x154)] {
        assert_eq!(apply(&mut ex, V::mm(v)).unwrap_err().status(), Some(code));
    }
    for v in [100, 300_000] {
        apply(&mut ex, V::mm(v)).unwrap();
        assert_eq!(ex.global_settings.mm, v);
    }
    assert_eq!(
        apply(&mut ex, V::Q(Some(LIMIT))),
        Err(Rejected {
            status: 0x154,
            detail: Some(LIMIT)
        })
    );
    assert_eq!(
        apply(&mut ex, V::nnn(Some(LIMIT))),
        Err(Rejected {
            status: 0x154,
            detail: Some(1)
        })
    );
}

#[test]
fn special_token_and_wrap_flag_change_the_end_block_send() {
    let mut ex = Exchange::new();
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 0,
            wei_decimals: 0
        };
        3
    ];
    ex.apply_global(3, &V::W(0), |_| b"HYPE2").unwrap();
    ex.apply_global(3, &V::W(1), |_| b"hype").unwrap();
    assert_eq!(ex.end_state.special_token, None);
    ex.apply_global(3, &V::W(2), |i| {
        assert_eq!(i, 2);
        b"HYPE"
    })
    .unwrap();
    apply(&mut ex, V::W(0)).unwrap();
    assert_eq!(
        apply(&mut ex, V::W(3)),
        Err(Rejected {
            status: 0xfa,
            detail: Some(3)
        })
    );
    for wrapped in [true, false] {
        apply(&mut ex, V::sss(wrapped)).unwrap();
        let input = EndBlockInput {
            sends: vec![SystemSend {
                context: [7; 32],
                token: 2,
                amount: 11,
                recipient: [4; 20],
            }],
            ..Default::default()
        };
        let result = ex.end_block_actions(
            input,
            |_, _| EndBlockCheck::Unchanged,
            |_, req| {
                assert_eq!(req.sender, [0x22; 20]);
                assert_eq!(matches!(req.route, EndBlockRoute::Wrapped { .. }), wrapped);
            },
        );
        assert_eq!(result.receipts.len(), 1);
    }
}

#[test]
fn dependent_settings_require_their_prior_writes() {
    let mut ex = Exchange::new();
    apply(&mut ex, V::X(5)).unwrap();
    assert_eq!(ex.global_settings.upper_x, 0);
    assert_eq!(
        apply(&mut ex, V::X(LIMIT)).unwrap_err().status(),
        Some(0x154)
    );
    ex.end_state.special_token = Some(0);
    apply(&mut ex, V::X(5)).unwrap();
    apply(&mut ex, V::Y(true)).unwrap();
    assert!(!ex.global_settings.upper_y);
    apply(&mut ex, V::Q(Some(0))).unwrap();
    apply(&mut ex, V::Y(true)).unwrap();
    apply(&mut ex, V::Q(None)).unwrap();
    apply(&mut ex, V::Y(false)).unwrap();
    assert!(ex.global_settings.upper_y);
}

#[test]
fn periods_clamp_or_reject_and_zero_divisors_have_no_status() {
    let mut ex = Exchange::new();
    ex.begin_block(1, 172_799_999);
    apply(&mut ex, V::bb(172_801)).unwrap();
    let period = ex.global_settings.bb.unwrap();
    assert_eq!(period.interval_ms.get(), 172_800_000);
    assert_eq!(period.periods_per_year, 182);
    apply(&mut ex, V::cc(86_400)).unwrap();
    let bucket = ex.global_settings.cc.unwrap();
    assert_eq!(bucket.last_bucket, 1);
    for seconds in [0, 172_801] {
        assert_eq!(
            apply(&mut ex, V::cc(seconds)).unwrap_err().status(),
            Some(0x153)
        );
        assert_eq!(ex.global_settings.cc, Some(bucket));
    }
    apply(&mut ex, V::ooo(125)).unwrap();
    assert_eq!(apply(&mut ex, V::ooo(3)).unwrap_err().status(), Some(0x155));
    for action in [V::bb(0), V::ooo(0)] {
        assert_eq!(apply(&mut ex, action), Err(DivisionByZero));
    }
    assert_eq!(ex.global_settings.aci, 125);
    assert_eq!(ex.global_settings.bb, Some(period));
}
