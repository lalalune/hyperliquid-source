//! RE-010-i3912-auction-vote-115, word 50 in each executor.
use action_wire::user::nested::global::{FKey, FValue, GlobalVote, Parameters, VoteF};
use exchange::{
    global_actions::GlobalActionError::{self, Rejected},
    orchestrator::Exchange,
};
use std::num::NonZeroU64;

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn apply(ex: &mut Exchange, key: FKey, value: FValue) -> Result<(), GlobalActionError> {
    let vote = GlobalVote::F(VoteF(key, value));
    assert_eq!(vote.selector().index(), 30);
    assert_eq!(vote.selector().names(), ("F", None));
    ex.apply_global(0, &vote, |_| panic!("no token name lookup"))
}

fn enable(d: u64, s: Option<u64>, i: u64, m: u64) -> FValue {
    FValue::E(Parameters {
        d: NonZeroU64::new(d),
        s,
        i: NonZeroU64::new(i),
        m,
    })
}

#[test]
fn keys_permute_slots_and_disable_ignores_token() {
    let mut ex = Exchange::new();
    for (key, token) in [(FKey::H, 7), (FKey::R, 8), (FKey::S, 9)] {
        ex.end_state.special_token = Some(token);
        apply(&mut ex, key, enable(0, None, 0, token + 1)).unwrap();
    }
    let slots = ex.global_settings.deploy_auctions;
    assert_eq!(slots.map(|x| x.unwrap().token), [8, 7, 9]);
    for row in slots.into_iter().flatten() {
        let a = row.auction;
        assert_eq!(a.amount, None);
        assert_eq!(
            (a.value, a.fallback, a.multiplier),
            (row.token + 1, row.token + 1, 2)
        );
        assert_eq!(a.bucket.interval_ms.get(), 111_600_000);
        assert_eq!(a.bucket.last_bucket, 282);
    }
    ex.end_state.special_token = None;
    for (key, index) in [(FKey::S, 2), (FKey::H, 1), (FKey::R, 0)] {
        let mut expected = ex.global_settings.deploy_auctions;
        expected[index] = None;
        apply(&mut ex, key, FValue::D).unwrap();
        assert_eq!(ex.global_settings.deploy_auctions, expected);
    }
}

#[test]
fn duration_cap_bucket_floor_and_restart() {
    let mut ex = Exchange::new();
    ex.end_state.special_token = Some(0);
    for (d, ms) in [
        (1, 1_000),
        (172_799, 172_799_000),
        (172_800, 172_800_000),
        (172_801, 172_800_000),
        (LIMIT - 1, 172_800_000),
    ] {
        for now in [0, 31_535_999_999, 31_536_000_000, 98_765_432_109] {
            ex.block_time_ms = now;
            apply(&mut ex, FKey::R, enable(d, Some(31), 7, 14)).unwrap();
            let mut a = ex.global_settings.deploy_auctions[0].unwrap().auction;
            assert_eq!(a.bucket.interval_ms.get(), ms);
            assert_eq!(a.bucket.last_bucket, (now / ms).max(31_536_000_000 / ms));
            assert_eq!((a.value, a.multiplier), (31, 7));
            a.restart();
            assert_eq!(a.value, 14);
        }
    }
    apply(
        &mut ex,
        FKey::R,
        enable(1, Some(LIMIT - 1), LIMIT - 1, LIMIT - 1),
    )
    .unwrap();
}

#[test]
fn first_error_and_no_partial_writes() {
    let mut ex = Exchange::new();
    ex.end_state.special_token = Some(12);
    apply(&mut ex, FKey::H, enable(4, Some(9), 2, 9)).unwrap();
    let before = ex.global_settings.deploy_auctions;
    for (token, value, status, detail) in [
        (
            None,
            enable(LIMIT, Some(LIMIT), LIMIT, LIMIT),
            0x154,
            Some(1),
        ),
        (None, enable(LIMIT, Some(u64::MAX), 0, 0), 0x154, Some(1)),
        (None, enable(LIMIT, None, 0, 0), 0x154, Some(LIMIT)),
        (None, enable(0, None, LIMIT, LIMIT), 0x10a, None),
        (
            Some(1),
            enable(0, None, LIMIT, u64::MAX),
            0x154,
            Some(LIMIT),
        ),
        (
            Some(1),
            enable(0, Some(0), 1, u64::MAX),
            0x154,
            Some(u64::MAX),
        ),
        (Some(1), enable(0, Some(8), 0, 9), 0x155, None),
    ] {
        ex.end_state.special_token = token;
        assert_eq!(
            apply(&mut ex, FKey::H, value),
            Err(Rejected { status, detail })
        );
        assert_eq!(ex.global_settings.deploy_auctions, before);
    }
}
