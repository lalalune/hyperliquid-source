//! Project the actual traded size into the two priority lanes.
use exchange::{
    assets::{PerpAsset, Side, SpotTokenMeta, Token},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi as Slot,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::Exchange,
    perp_fill_margin::{FillParticipant, PerpFill},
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
                reset_recent_oi_bucket_guard: vec![],
                assets_at_open_interest_cap: vec![],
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
                    daily_px_range: 0,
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
    for line in io::stdin().lock().lines().map(Result::unwrap) {
        let f: Vec<i128> = line
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [side, raw, bid, px, lots, remaining, quote, hype, price, hype_px, scale, hype_scale, _] =
            f[..]
        else {
            unreachable!()
        };
        let asset = PerpAsset(raw as u64);
        let mut ex = registry();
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
        ex.dex_registry
            .get_mut(Slot(asset.pdi().0 as usize))
            .unwrap()
            .clearinghouse
            .quote_token = Token(quote as u64);
        let lots = lots.min(remaining) as u64;
        let participants = std::array::from_fn(|i| FillParticipant {
            user: [i as u8; 20],
            before: 0,
            oid: 123 + i as u64,
            client_id: None,
            builder: None,
        });
        let fill = PerpFill {
            sides: participants,
            asset,
            price: px as u64,
            lots,
            notional: lots * px as u64,
            time: ExchangeTime::from_words([0x7fffd6de, 523, 71000]).unwrap(),
            taker_side: Side::from_raw_byte(side as u8),
        };
        let result = ex.perp_placement_fill(&fill, bid as u32).unwrap();
        print!(
            "{} {} {} {}",
            result.asset.0,
            result.lots,
            result.notional,
            u8::from(result.second_side)
        );
        for amount in result.priority {
            print!(
                " {} {}",
                u8::from(amount.is_some()),
                amount.unwrap_or_default()
            );
        }
        println!();
    }
}
