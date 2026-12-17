//! RE-010, #115. Test the three perpetual-only wrappers through shared admission.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState, FROZEN_TOKEN, MISSING_USER},
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{
    InvalidReference, InvalidText, Overflow, Rejected, SpotNotSupported, Truncated,
};
use HandlerArgs::{TopUpStrictIsolatedMargin, UpdateIsolatedMargin, UpdateUserLeverage};
use HandlerResult::Forwarded;

const ORIGINAL: [u8; 20] = [0x11; 20];
const EFFECTIVE: [u8; 20] = [0x23; 20];
const LIMIT: i64 = 0x0ccc_cccc_cccc_cccc;

fn state() -> TradingState {
    let mut s = TradingState::default();
    for _ in 0..2 {
        s.dexes.push(DexState {
            market_count: 2,
            ..Default::default()
        });
    }
    s.spot.pairs = vec![[0, 1], [2, 1]];
    s.spot.frozen = vec![None; 3];
    s.users.insert(EFFECTIVE, None);
    s
}

fn run<'a>(
    state: &mut TradingState,
    data: &'a [u8],
    strings: &'a [(usize, &'a [u8])],
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(ORIGINAL, EFFECTIVE)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &SelectorState {
            sends_disabled: true,
            ..Default::default()
        },
        restricted: &BTreeSet::new(),
        state,
        accounts: &mut Default::default(),
    }
    .handle(
        ActionView {
            strings,
            ..ActionView::inline(data)
        },
        ORIGINAL,
        &HandlerContext::default(),
        |_, _| panic!("unexpected resolver"),
        |call| {
            assert_eq!((call.original, call.effective), (ORIGINAL, EFFECTIVE));
            call.arguments
        },
    )
}

fn margin(asset: u32, amount: i64) -> [u8; 21] {
    let mut data = [0; 21];
    data[0] = 0xab;
    data[8..16].copy_from_slice(&amount.to_le_bytes());
    data[16..20].copy_from_slice(&asset.to_le_bytes());
    data
}

fn top_up(asset: u32, len: u64) -> [u8; 36] {
    let mut data = [0; 36];
    data[0] = 0xac;
    data[16..24].fill(0xff); // No native pointer is dereferenced.
    data[24..32].copy_from_slice(&len.to_le_bytes());
    data[32..].copy_from_slice(&asset.to_le_bytes());
    data
}

fn leverage(asset: u32, is_cross: bool, value: u32) -> [u8; 17] {
    let mut data = [0; 17];
    data[0] = 0xad;
    data[8..12].copy_from_slice(&value.to_le_bytes());
    data[12..16].copy_from_slice(&asset.to_le_bytes());
    data[16] = is_cross as u8;
    data
}

#[test]
fn magnitude_is_unsigned_but_call_keeps_the_sign() {
    for ntli in [1 - LIMIT, -1, 0, 1, LIMIT - 1] {
        for side in [0, 1] {
            let mut data = margin(110_001, ntli);
            data[20] = side;
            assert_eq!(
                run(&mut state(), &data, &[]),
                Ok(Forwarded(UpdateIsolatedMargin { perp: 10_001, ntli }))
            );
        }
    }
    for (amount, magnitude) in [
        (LIMIT, LIMIT as u64),
        (-LIMIT, LIMIT as u64),
        (i64::MIN, 1 << 63),
        (i64::MAX, i64::MAX as u64),
    ] {
        let mut s = state();
        assert_eq!(
            run(&mut s, &margin(0, amount), &[]),
            Err(Overflow(magnitude))
        );
        assert_eq!(s.users[&EFFECTIVE], Some(true));
    }
}

#[test]
fn spot_beats_overflow_and_text_errors_after_freeze_check() {
    for data in [
        margin(10_001, i64::MIN).as_slice(),
        &top_up(10_001, 101),
        &top_up(10_001, 2),
        &leverage(10_001, false, 0),
    ] {
        let mut s = state();
        assert_eq!(run(&mut s, data, &[]), Err(SpotNotSupported(1)));
        s.spot.frozen[1] = Some(BTreeSet::from([EFFECTIVE]));
        assert_eq!(run(&mut s, data, &[]), Err(Rejected(FROZEN_TOKEN)));
    }
    assert_eq!(
        run(&mut state(), &top_up(10_002, 101), &[]),
        Err(Rejected(0x195))
    );
    let mut s = state();
    s.users.clear();
    assert_eq!(
        run(&mut s, &top_up(1, 101), &[]),
        Err(Rejected(MISSING_USER))
    );
}

#[test]
fn top_up_preserves_the_binary64_argument_without_a_local_range_check() {
    for (text, value) in [
        ("-1.25", -1.25_f64),
        ("0", 0.),
        ("2.5", 2.5),
        ("2.5e2", 250.),
    ] {
        assert_eq!(
            run(
                &mut state(),
                &top_up(110_000, text.len() as u64),
                &[(8, text.as_bytes())]
            ),
            Ok(Forwarded(TopUpStrictIsolatedMargin {
                perp: 10_000,
                leverage_bits: value.to_bits()
            }))
        );
    }
    let mut hundred = [b'0'; 100];
    hundred[99] = b'3';
    assert_eq!(
        run(&mut state(), &top_up(1, 100), &[(8, &hundred)]),
        Ok(Forwarded(TopUpStrictIsolatedMargin {
            perp: 1,
            leverage_bits: 3.0f64.to_bits()
        }))
    );
}

#[test]
fn top_up_bounds_detached_text_and_propagates_parse_failure() {
    for len in [101, u64::MAX] {
        assert_eq!(
            run(&mut state(), &top_up(1, len), &[]),
            Err(Rejected(0x158))
        );
    }
    for text in ["", "NaN", "inf", "1.2.3", "1e400"] {
        assert_eq!(
            run(
                &mut state(),
                &top_up(1, text.len() as u64),
                &[(8, text.as_bytes())]
            ),
            Err(Rejected(0xb0))
        );
    }
    assert_eq!(
        run(&mut state(), &top_up(1, 1), &[(8, &[0xff])]),
        Err(InvalidText(8))
    );
    assert_eq!(
        run(&mut state(), &top_up(1, 2), &[(8, b"3")]),
        Err(InvalidReference(8))
    );
    assert_eq!(
        run(&mut state(), &top_up(1, 1), &[]),
        Err(InvalidReference(8))
    );
}

#[test]
fn leverage_does_not_narrow_or_validate_the_value_in_the_wrapper() {
    for is_cross in [false, true] {
        for value in [0, 1, 0x1234_5678, u32::MAX] {
            assert_eq!(
                run(&mut state(), &leverage(110_001, is_cross, value), &[]),
                Ok(Forwarded(UpdateUserLeverage {
                    perp: 10_001,
                    is_cross,
                    leverage: value
                }))
            );
        }
    }
}

#[test]
fn incomplete_scalar_fields_never_reach_the_call() {
    for input in [
        &margin(0, 1)[..19],
        &top_up(0, 0)[..35],
        &leverage(0, false, 1)[..16],
    ] {
        assert_eq!(run(&mut state(), input, &[]), Err(Truncated));
    }
}
