//! RE-010. Arm 36 returns tag 4 even on errors after admission.
use action_dispatch::twap_order::{Details, Rejection, Trigger};
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, Market, TradingState},
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const ORIGINAL: [u8; 20] = [0x71; 20];
const USER: [u8; 20] = [0x91; 20];
const NONE: u64 = 1 << 63;

fn state() -> TradingState {
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 2,
        ..Default::default()
    });
    state.spot.pairs.push([1, 0]);
    state.spot.frozen = vec![None, None];
    state.users.insert(USER, None);
    state
}

fn order(asset: u32, quantity: u64, minutes: u64) -> [u8; 88] {
    let mut b = [0xff; 88];
    b[..8].copy_from_slice(&0xaa_u64.to_le_bytes());
    b[8..16].copy_from_slice(&(NONE + 1).to_le_bytes());
    b[64..72].copy_from_slice(&quantity.to_le_bytes());
    b[72..80].copy_from_slice(&minutes.to_le_bytes());
    b[80..84].copy_from_slice(&asset.to_le_bytes());
    b[84..87].copy_from_slice(&[1, 0, 1]);
    b
}

fn handle<'a>(
    state: &mut TradingState,
    action: ActionView<'a>,
    context: &HandlerContext,
    spot_disabled: bool,
    restricted: bool,
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    let mut blocked = BTreeSet::new();
    if restricted {
        blocked.insert(USER);
    }
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(ORIGINAL, USER)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &SelectorState {
            sends_disabled: spot_disabled,
            ..Default::default()
        },
        restricted: &blocked,
        state,
        accounts: &mut Default::default(),
    };
    gate.handle(
        action,
        ORIGINAL,
        context,
        |_, _| panic!("unexpected resolver"),
        |call| {
            assert_eq!((call.original, call.effective), (ORIGINAL, USER));
            assert_eq!(call.arm.index, 36);
            call.arguments
        },
    )
}

#[test]
fn disabled_twaps_do_not_reach_the_market_check() {
    for asset in [1, 10_000] {
        let b = order(asset, 1, 0);
        let r = handle(
            &mut state(),
            ActionView::inline(&b),
            &Default::default(),
            false,
            false,
        );
        assert_eq!(r, Ok(HandlerResult::TwapOrderRejected(Rejection::Disabled)));
    }
}

fn enabled() -> HandlerContext {
    let mut ctx = HandlerContext::default();
    ctx.twap.enabled = true;
    ctx.twap.perp_decimals.insert(1, 5);
    ctx.twap.spot_decimals.insert(1, 6);
    ctx
}

#[test]
fn precedence_and_duration_payload() {
    use Rejection::*;
    let mut ctx = enabled();
    ctx.twap.spot_decimals.clear();
    ctx.twap.perp_decimals.clear();
    let b = order(10_000, 0, 0);
    let action = ActionView::inline(&b);
    let mut s = state();
    assert_eq!(
        handle(&mut s, action, &ctx, true, true),
        Err(DispatchError::Rejected(0x120))
    );
    s.spot.frozen[0] = Some(BTreeSet::from([USER]));
    assert_eq!(
        handle(&mut s, action, &ctx, true, false),
        Err(DispatchError::Rejected(0x16e))
    );
    assert_eq!(
        handle(&mut state(), action, &Default::default(), true, false),
        Ok(HandlerResult::TwapOrderRejected(SpotDisabled))
    );
    for asset in [1, 10_000] {
        for minutes in [0, 4, 10_081, u64::MAX] {
            let b = order(asset, 1, minutes);
            let mut state = state();
            assert_eq!(
                handle(&mut state, ActionView::inline(&b), &ctx, false, false),
                Ok(HandlerResult::TwapOrderRejected(Duration(minutes)))
            );
            assert_eq!(state.users[&USER], (asset == 1).then_some(true));
        }
        for minutes in [5, 10_080] {
            let b = order(asset, 1, minutes);
            assert!(matches!(
                handle(&mut state(), ActionView::inline(&b), &ctx, false, false),
                Err(DispatchError::MissingSizeDecimals(_))
            ));
        }
    }
}

#[test]
fn spot_and_perp_have_different_zero_and_reducing_rules() {
    use Rejection::*;
    for (asset, size, reducing, halted, expected) in [
        (1, 1, true, true, Size),
        (1, 0, false, true, ZeroSize),
        (1, 0, true, true, Halted),
        (10_000, 1, true, true, Size),
        (10_000, 0, true, true, ZeroSize),
        (10_000, 100, true, true, Halted),
        (10_000, 100, true, false, SpotReduceOnly),
        (10_000, 100, false, false, SpotVault),
    ] {
        let mut ctx = enabled();
        if halted {
            ctx.twap.halted.extend([Market::Perp(1), Market::Spot(0)]);
        }
        let mut b = order(asset, size, 15);
        b[85] = u8::from(reducing);
        assert_eq!(
            handle(&mut state(), ActionView::inline(&b), &ctx, false, reducing),
            Ok(HandlerResult::TwapOrderRejected(expected))
        );
    }
    let mut b = order(1, 0, 15);
    b[85] = 1;
    let r = handle(&mut state(), ActionView::inline(&b), &enabled(), true, true).unwrap();
    let HandlerResult::Forwarded(HandlerArgs::TwapOrder(order)) = r else {
        panic!("reduce-only zero")
    };
    assert_eq!(
        (order.quantity, order.lots, order.reduce_only),
        (0, 0, true)
    );
}

#[test]
fn captures_optional_details_and_flags_independently() {
    let mut b = order(1, 123_000, 10_080);
    b[8..16].copy_from_slice(&7u64.to_le_bytes());
    b[24..32].copy_from_slice(&4u64.to_le_bytes());
    b[32] = 0;
    b[40..48].copy_from_slice(&101u64.to_le_bytes());
    b[56..64].copy_from_slice(&101u64.to_le_bytes());
    let s = "x".repeat(101);
    let detached: &[(usize, &[u8])] = &[(8, b"10.5"), (0x28, s.as_bytes())];
    for (first, second, expected) in [
        (NONE + 1, 101, None),
        (
            NONE,
            NONE,
            Some(Details {
                trigger: None,
                s: None,
            }),
        ),
        (
            NONE,
            101,
            Some(Details {
                trigger: None,
                s: Some(s.clone()),
            }),
        ),
        (
            7,
            NONE,
            Some(Details {
                trigger: Some(Trigger {
                    p: "10.5".into(),
                    a: false,
                }),
                s: None,
            }),
        ),
        (
            7,
            101,
            Some(Details {
                trigger: Some(Trigger {
                    p: "10.5".into(),
                    a: false,
                }),
                s: Some(s.clone()),
            }),
        ),
    ] {
        b[8..16].copy_from_slice(&first.to_le_bytes());
        b[40..48].copy_from_slice(&second.to_le_bytes());
        let action = ActionView {
            strings: detached,
            ..ActionView::inline(&b)
        };
        let r = handle(&mut state(), action, &enabled(), true, false).unwrap();
        let HandlerResult::Forwarded(HandlerArgs::TwapOrder(order)) = r else {
            panic!("incorrect delegate")
        };
        assert_eq!(order.details, expected);
        assert_eq!(
            (order.market, order.quantity, order.lots, order.minutes),
            (Market::Perp(1), 123_000, 123, 10_080)
        );
        assert!(order.is_buy && order.randomize && !order.reduce_only);
    }
}

#[test]
fn corrupt_and_empty_detail_inputs() {
    let mut b = order(1, 1000, 5);
    assert_eq!(
        handle(
            &mut state(),
            ActionView::inline(&b[..86]),
            &enabled(),
            false,
            false
        ),
        Err(DispatchError::Truncated)
    );
    b[8..64].fill(0);
    let r = handle(
        &mut state(),
        ActionView::inline(&b),
        &enabled(),
        false,
        false,
    )
    .unwrap();
    let HandlerResult::Forwarded(HandlerArgs::TwapOrder(order)) = r else {
        panic!("empty strings")
    };
    assert_eq!(
        order.details,
        Some(Details {
            trigger: Some(Trigger {
                p: String::new(),
                a: false
            }),
            s: Some(String::new())
        })
    );
    b[24] = 1;
    assert_eq!(
        handle(
            &mut state(),
            ActionView::inline(&b),
            &enabled(),
            false,
            false
        ),
        Err(DispatchError::InvalidReference(8))
    );
    let action = ActionView {
        strings: &[(8, &[0xff])],
        ..ActionView::inline(&b)
    };
    assert_eq!(
        handle(&mut state(), action, &enabled(), false, false),
        Err(DispatchError::InvalidText(8))
    );
}
