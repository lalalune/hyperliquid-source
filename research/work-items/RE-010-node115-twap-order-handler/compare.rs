//! Compare the public handler path against the fixed-memory instruction traces.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, Market, TradingState},
    selection::{ActionView, Admission, HandlerArgs, HandlerContext, HandlerResult},
    twap_order::Rejection,
};
use std::collections::BTreeMap;
use std::io::{self, BufRead};

fn main() {
    let mut total = 0;
    for line in io::stdin().lock().lines().skip(1) {
        let line = line.unwrap();
        let fields: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [spot, enabled, minutes, size, dec, reduce, halt, vault, status, value]: [u64; 10] =
            fields.try_into().unwrap();
        let mut state = TradingState::default();
        state.spot.pairs.push([1, 0]);
        state.spot.frozen = vec![None, None];
        state.dexes.push(DexState {
            market_count: 2,
            ..Default::default()
        });
        let user = [0x71; 20];
        let other = [0x91; 20];
        let overrides = BTreeMap::from([(if vault == 1 { user } else { other }, other)]);
        state.users.insert(user, None);
        state.users.insert(other, None);
        let (market, asset) = if spot == 1 {
            (Market::Spot(0), 10_000u32)
        } else {
            (Market::Perp(1), 1u32)
        };
        let mut ctx = HandlerContext::default();
        ctx.twap.enabled = enabled != 0;
        ctx.twap.spot_decimals.insert(1, dec as u8);
        ctx.twap.perp_decimals.insert(1, dec as u8);
        if halt == 1 {
            ctx.twap.halted.insert(market);
        }
        let mut action = [0; 88];
        action[0] = 0xaa;
        action[8..16].copy_from_slice(&((1u64 << 63) + 1).to_le_bytes());
        action[64..72].copy_from_slice(&size.to_le_bytes());
        action[72..80].copy_from_slice(&minutes.to_le_bytes());
        action[80..84].copy_from_slice(&asset.to_le_bytes());
        action[84] = 1;
        action[85] = reduce as u8;
        let mut gate = Admission {
            overrides: Overrides::Tree(&overrides),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            selector: &Default::default(),
            restricted: &Default::default(),
            state: &mut state,
            accounts: &mut Default::default(),
        };
        let outcome = gate
            .handle(
                ActionView::inline(&action),
                user,
                &ctx,
                |_, _| unreachable!(),
                |call| {
                    assert_eq!(call.original, user);
                    assert_eq!(call.effective, if vault == 1 { other } else { user });
                    let HandlerArgs::TwapOrder(request) = call.arguments else {
                        panic!("wrong handler")
                    };
                    assert_eq!(
                        (request.market, request.quantity, request.minutes),
                        (market, size, minutes)
                    );
                    assert_eq!(request.reduce_only, reduce == 1);
                    request.lots
                },
            )
            .unwrap();
        let result = match outcome {
            HandlerResult::Forwarded(lots) => (0x1a2, lots),
            HandlerResult::TwapOrderRejected(reason) => (
                u64::from(reason.code()),
                if let Rejection::Duration(m) = reason {
                    m
                } else {
                    0
                },
            ),
            _ => panic!("unexpected handler result"),
        };
        assert_eq!(result, (status, value), "{line}");
        total += 1;
    }
    assert_eq!(total, 264);
    println!("{total} TWAP guard outcomes matched the instruction evaluator");
}
