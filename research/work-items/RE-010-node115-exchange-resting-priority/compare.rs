//! Compare actual Rust order and owner lookup with the six native sites.
use exchange::{
    assets::{
        NoopOverflowSink, PerpAsset, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token,
    },
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi as Slot,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, Book, InsertOrderRequest, UnboundedRiskOracle},
};
use std::io::{self, BufRead};
fn registry() -> Exchange {
    let stamp = Timestamp {
        date: Date::new(2024, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    let mut ex = Exchange::new();
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            Default::default(),
        )
        .unwrap();
    ex.dex_registry
        .register_hip3(
            DexMetadata::Hip3 {
                schema: Box::new(Hip3Schema {
                    name: "orders".into(),
                    full_name: String::new(),
                    deployer: [0; 20],
                    oracle_updater: None,
                    fee_recipient: None,
                    asset_to_oi_cap: Default::default(),
                    sub_deployers: Default::default(),
                }),
                state: Hip3State {
                    last_settlement_time: stamp,
                    deploy_time: stamp,
                    n_reserve_deployments_used: 0,
                    disabled_state: DisabledState::Na,
                    m: true,
                },
                limits: Hip3Limits {
                    total_oi_cap2: 0,
                    oi_sz_cap_per_perp: 0,
                    max_transfer_ntl2: 0,
                    max_under_initial_margin_transfer_ntl2: 0,
                    daily_px_range: std::num::NonZeroU64::MIN,
                    max_n_users_with_positions: 0,
                },
                backstop_liquidator_state: None,
                ss: None,
                df: None,
            },
            Default::default(),
        )
        .unwrap();
    ex
}

fn main() {
    let perp = std::env::args().nth(1).unwrap() == "perp";
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        let f: Vec<i128> = line
            .split_ascii_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [market, px, size, bid, quote, hype, price, hype_px, scale, hype_scale, state, count, _] =
            f[..]
        else {
            unreachable!()
        };
        let mut ex = registry();
        let user = std::array::from_fn(|i| i as u8);
        ex.end_state.special_token = u64::try_from(hype).ok();
        for (i, val) in [1, price, hype_px].into_iter().enumerate() {
            if let Ok(price) = u64::try_from(val) {
                ex.token_prices.insert(Token(i as u64), price);
            }
        }
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 8,
                wei_decimals: 8,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 2 + scale as u8,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 2 + hype_scale as u8,
            },
        ];
        for i in 0..2 {
            let token = Token(if i == market as usize {
                quote as u64
            } else {
                2
            });
            ex.spot_meta.universe.push(SpotPairMeta {
                base: Token(2),
                quote: token,
            });
            ex.dex_registry
                .get_mut(Slot(i))
                .unwrap()
                .clearinghouse
                .quote_token = token;
        }
        let a = PerpAsset(market as u64 * 10000);
        let b = SpotAsset(market as u64);
        let book: &mut Book = if perp {
            ex.perp_books.entry_or_default(a)
        } else {
            ex.spot_orders.book_mut(b)
        };
        for i in 0..count {
            if state == 1 {
                break;
            }
            let last = i == count - 1;
            // An out-of-range or vacant native slot has no logical live order.
            if last && matches!(state, 3 | 4) {
                continue;
            }
            let mut owner = user;
            if last && state == 5 {
                owner[19] = 255;
            }
            let order = InsertOrderRequest {
                oid: if last {
                    81 + u64::from(state == 2)
                } else {
                    83 + i as u64
                },
                user: owner,
                side: Side::Ask,
                limit_px: Px(if last { px as u64 } else { 1 }),
                sz: Sz(if last { size as u64 } else { 2 }),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 1,
                cloid: None,
            };
            book.insert_order(
                order,
                &mut UnboundedRiskOracle::default(),
                &mut NoopOverflowSink,
            )
            .unwrap();
        }
        let result = if perp {
            ex.resting_priority_charge(user, a, 81, bid as u32)
        } else {
            ex.resting_priority_charge(user, b, 81, bid as u32)
        };
        match result {
            Ok(Some(amount)) => println!("0x1a2 {amount}"),
            Ok(None) => println!("- 0"),
            Err(error) => println!("{:#x} 0", error.status().expect("valid metadata")),
        }
    }
}
