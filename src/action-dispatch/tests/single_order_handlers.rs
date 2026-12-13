//! RE-010. Modify and TwapCancel use distinct calls after admission.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, Market, TradingState},
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{Overflow, Rejected, Truncated};

const ORIGINAL: [u8; 20] = [0x11; 20];
const EFFECTIVE: [u8; 20] = [0x23; 20];
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn state() -> TradingState {
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 2,
        ..Default::default()
    });
    state.spot.pairs.push([0, 1]);
    state.spot.frozen = vec![None, None];
    state.users.insert(EFFECTIVE, None);
    state
}

fn run<'a>(
    state: &mut TradingState,
    bytes: &'a [u8],
    disabled: bool,
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(ORIGINAL, EFFECTIVE)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &SelectorState {
            sends_disabled: disabled,
            ..Default::default()
        },
        restricted: &BTreeSet::from([EFFECTIVE]),
        state,
        accounts: &mut Default::default(),
    };
    gate.handle(
        ActionView::inline(bytes),
        ORIGINAL,
        &HandlerContext::default(),
        |_, _| panic!("unexpected resolver"),
        |call| {
            assert_eq!((call.original, call.effective), (ORIGINAL, EFFECTIVE));
            call.arguments
        },
    )
}

fn modify(asset: u32) -> [u8; 89] {
    let mut input = std::array::from_fn(|i| (i as u8).wrapping_mul(73));
    input[..8].copy_from_slice(&0x92u64.to_le_bytes());
    input[64..68].copy_from_slice(&asset.to_le_bytes());
    input[86] = 1;
    input[88] = 0xa5;
    input
}

fn cancel(asset: u32, id: u64) -> [u8; 20] {
    let mut input = [0; 20];
    input[..8].copy_from_slice(&0xa9u64.to_le_bytes());
    input[8..16].copy_from_slice(&id.to_le_bytes());
    input[16..].copy_from_slice(&asset.to_le_bytes());
    input
}

#[test]
fn disabled_spot_paths_end_locally() {
    assert_eq!(
        run(&mut state(), &modify(10_000), true),
        Err(Rejected(0x108))
    );
}

#[test]
fn disabled_twap_ends_locally() {
    assert_eq!(
        run(&mut state(), &cancel(10_000, 0), true),
        Ok(HandlerResult::TwapCancelRejected(0x108))
    );
}

#[test]
fn modify_preserves_one_row_and_the_separate_mode() {
    for (asset, market) in [(1, Market::Perp(1)), (10_000, Market::Spot(0))] {
        let input = modify(asset);
        let HandlerResult::Forwarded(HandlerArgs::Modify {
            change,
            mode,
            market: resolved,
        }) = run(&mut state(), &input, asset == 1).unwrap()
        else {
            panic!("wrong modify call")
        };
        assert_eq!(change.key, input[8..32]);
        assert_eq!(change.order, input[32..88]);
        assert_eq!((mode, resolved), (0xa5, market));
    }
}

#[test]
fn modify_reducing_flag_and_mode_are_independent() {
    let mut input = modify(1);
    input[86] = 0;
    assert_eq!(run(&mut state(), &input, false), Err(Rejected(0x120)));
    input[86] = 1;
    let mut s = state();
    assert_eq!(run(&mut s, &input[..88], false), Err(Truncated));
    assert_eq!(s.users[&EFFECTIVE], Some(true));
    input[88] = 0;
    assert!(matches!(
        run(&mut s, &input, false),
        Ok(HandlerResult::Forwarded(HandlerArgs::Modify {
            mode: 0,
            ..
        }))
    ));
}

#[test]
fn cancel_resolves_both_markets_and_bounds_the_id() {
    for (asset, market) in [(1, Market::Perp(1)), (10_000, Market::Spot(0))] {
        for id in [0, LIMIT - 1] {
            assert_eq!(
                run(&mut state(), &cancel(asset, id), asset == 1),
                Ok(HandlerResult::Forwarded(HandlerArgs::TwapCancel {
                    market,
                    id
                }))
            );
        }
        for id in [LIMIT, u64::MAX] {
            assert_eq!(
                run(&mut state(), &cancel(asset, id), true),
                Err(Overflow(id))
            );
        }
    }
}

#[test]
fn market_and_frozen_errors_precede_both_spot_guards() {
    let mut s = state();
    s.spot.frozen[1] = Some(BTreeSet::from([EFFECTIVE]));
    assert_eq!(run(&mut s, &modify(10_000), true), Err(Rejected(0x16e)));
    assert_eq!(
        run(&mut s, &cancel(10_000, LIMIT), true),
        Err(Rejected(0x16e))
    );
    assert_eq!(
        run(&mut s, &cancel(10_001, LIMIT), true),
        Err(Rejected(0x195))
    );
    let mut s = state();
    assert_eq!(run(&mut s, &cancel(1, LIMIT), true), Err(Overflow(LIMIT)));
    assert_eq!(s.users[&EFFECTIVE], Some(true));
    assert_eq!(run(&mut s, &cancel(1, 1)[..19], false), Err(Truncated));
}
