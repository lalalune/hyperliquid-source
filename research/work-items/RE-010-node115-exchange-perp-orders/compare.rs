//! Independent exchange library driven by the same synthetic snapshots as the ELF interpreter.
use exchange::{
    action_dispatch::{checks::Market, order_batch::Batch},
    action_wire::user::orders::Grouping,
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    trading::{AccountGate, OrderContext, OrderError, OrderRisk},
};
use std::io::{self, BufRead};

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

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
    let mut exchange = registry();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let user = bytes(fields.next().unwrap());
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let decimals = next() as u8;
        let oracle = next() as i64;
        let band = f64::from_bits(next());
        let tier = fields.next().unwrap().parse::<u8>().ok();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let halted = next() != 0;
        let gate = next();
        let account_mode = next() as u8;
        let present = next() != 0;
        let full = next() != 0;
        let at = |n| ExchangeTime::from_words([0x7fffd6de, 0, n]).unwrap();
        let mut context = OrderContext {
            user,
            markets: Default::default(),
            band,
            account_mode,
            now: at(next() as u32),
            activation_time: at(5),
            counter: next(),
            base_counter: next(),
            activation_counter: next(),
        };
        for pdi in 0..2 {
            let house = &mut exchange
                .dex_registry
                .get_mut(exchange::dex_registry::registry::Pdi(pdi))
                .unwrap()
                .clearinghouse;
            house.perp_meta = PerpMeta::new(
                Pdi(pdi as u64),
                vec![
                    PerpAssetMeta {
                        name: String::new(),
                        sz_decimals: decimals,
                        max_leverage: 0,
                    };
                    2
                ],
            );
            house.oracle_prices = vec![oracle; 2];
            house.halted_perps.clear();
            for index in 0..2 {
                let asset = PerpAsset(10000 * pdi as u64 + index);
                if halted && index == 0 {
                    house.halted_perps.insert(asset);
                }
                let enabled = if index == 0 {
                    matches!(gate, 2 | 4)
                } else {
                    matches!(gate, 2 | 3)
                };
                context.markets.insert(
                    asset,
                    OrderRisk {
                        first_tier_leverage: tier,
                        account_gate: (gate != 0).then_some(AccountGate {
                            enabled,
                            present,
                            count: 1,
                            limit: if full { 1 } else { 2 },
                        }),
                    },
                );
            }
        }
        let grouping = match next() {
            0 => Grouping::Na,
            1 => Grouping::NormalTpsl,
            2 => Grouping::PositionTpsl,
            3 => Grouping::P(0),
            _ => unreachable!(),
        };
        let rows: Vec<[u8; 56]> = fields.map(bytes).collect();
        let index = rows
            .first()
            .map(|r| u32::from_le_bytes(r[32..36].try_into().unwrap()) as usize)
            .unwrap_or(0);
        let first_market = Market::Perp(if index >= 110000 {
            index - 100000
        } else {
            index
        });
        let batch = Batch {
            first_market,
            rows,
            grouping,
            builder: None,
        };
        match exchange.prepare_perp_batch(&batch, &context, |_, _, _| {
            panic!("unexpected authorization")
        }) {
            Ok(orders) => {
                print!("418");
                for order in orders {
                    print!(" ");
                    for byte in order.prepared_row() {
                        print!("{byte:02x}");
                    }
                }
            }
            Err(error) => {
                print!("{}", error.status().expect("adapter failure"));
                match error {
                    OrderError::Market { external, reason } => print!(" {external} {reason}"),
                    OrderError::TradingMode(code) => print!(" {code}"),
                    OrderError::Notional { limit_bits } => print!(" {limit_bits}"),
                    OrderError::Band { percent_bits } => print!(" {percent_bits}"),
                    OrderError::AssetOutOfRange(asset) => print!(" {}", asset.0),
                    OrderError::Status(_) => (),
                    _ => unreachable!(),
                }
            }
        }
        println!();
    }
}
