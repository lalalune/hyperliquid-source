//! RE-007 (#3916): replay the node #115 price-band gate 0x4488e00 against
//! `Exchange::perp_price_allowed`.
//!
//! research/work-items/RE-007-i3916-risk-price-band-gate/emulate.py interprets
//! the #115 bytes of 0x4488e00 and its callees (timed-price lookup 0x38bb170
//! with chrono helpers, ring-buffer search 0x4551d60, margin-table resolver
//! 0x3c43150) with tools/x86_115.py and records one result per row. Each row
//! is rebuilt here as model state: per-asset record +0x00 -> reference price,
//! +0x20 -> oracle price, +0x40/+0x50 -> timed price and stamp, the three
//! width maps -> MatchBands, the first tier's leverage byte -> OrderRisk, and
//! clearinghouse +0x378 == i64::MIN -> Main DEX.
use exchange::{
    assets::{PerpAsset, Px, Side},
    clock::ExchangeTime,
    dex_registry::{
        date_time_display::{Date, Time},
        disabled_record::Timestamp,
        disabled_state_codec::DisabledState,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    orchestrator::{Exchange, PerpDexClearinghouse},
    perp_match_entry::MatchBands,
    trading::{OrderContext, OrderRisk},
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-007-i3916-risk-price-band-gate/vectors.tsv");

fn words(field: &str) -> [u32; 3] {
    let mut it = field.split(',').map(|w| w.parse::<u32>().unwrap());
    [it.next().unwrap(), it.next().unwrap(), it.next().unwrap()]
}

fn width(field: &str) -> Option<f64> {
    (field != "-").then(|| f64::from_bits(u64::from_str_radix(field, 16).unwrap()))
}

fn main_metadata() -> DexMetadata {
    DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    }
}

fn hip3_metadata() -> DexMetadata {
    let ts = Timestamp {
        date: Date::new(2025, 1).unwrap(),
        time: Time::new(0, 0).unwrap(),
    };
    DexMetadata::Hip3 {
        limits: Hip3Limits {
            total_oi_cap2: 0,
            oi_sz_cap_per_perp: 0,
            max_transfer_ntl2: 0,
            max_under_initial_margin_transfer_ntl2: 0,
            daily_px_range: std::num::NonZeroU64::MIN,
            max_n_users_with_positions: 0,
        },
        schema: Box::new(Hip3Schema {
            name: "band".into(),
            full_name: "Band".into(),
            deployer: [1; 20],
            oracle_updater: None,
            fee_recipient: None,
            asset_to_oi_cap: Default::default(),
            sub_deployers: Default::default(),
        }),
        state: Hip3State {
            last_settlement_time: ts,
            deploy_time: ts,
            n_reserve_deployments_used: 0,
            disabled_state: DisabledState::Na,
            m: true,
        },
        backstop_liquidator_state: None,
        ss: None,
        df: None,
    }
}

#[test]
fn price_band_gate_matches_115_emulation() {
    let mut lines = VECTORS.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let col = |name: &str| header.iter().position(|h| *h == name).unwrap();
    let (mut checked, mut panics) = (0, 0);
    for line in lines {
        let row: Vec<&str> = line.split('\t').collect();
        let get = |name: &str| row[col(name)];
        let num = |name: &str| get(name).parse::<u64>().unwrap();
        let id = get("id");
        let result = get("result");
        if result.starts_with("panic:") {
            // #115 indexes per-asset state the model looks up by key; no model counterpart.
            panics += 1;
            continue;
        }
        let main = get("main") == "1";
        assert_eq!(num("dex"), num("house_dex"), "{id}");
        let asset = PerpAsset(num("dex") * 10_000 + num("local"));
        let mut house = PerpDexClearinghouse {
            oracle_prices: vec![i64::try_from(num("oracle")).unwrap(); num("oracle_len") as usize],
            ..Default::default()
        };
        house.order_caps.reference_prices.insert(asset, num("mark"));
        house.match_bands.insert(
            asset,
            MatchBands {
                flagged: get("flag") == "1",
                timed_price: Some((
                    Px(num("timed_px")),
                    ExchangeTime::from_words(words(get("stamp"))).expect(id),
                )),
                normal: width(get("normal")),
                primary: width(get("primary")),
                secondary: width(get("secondary")),
            },
        );
        let mut ex = Exchange::new();
        if main {
            ex.dex_registry.register_main(main_metadata(), house).unwrap();
        } else {
            ex.dex_registry
                .register_main(main_metadata(), PerpDexClearinghouse::default())
                .unwrap();
            ex.dex_registry.register_hip3(hip3_metadata(), house).unwrap();
        }
        let table = num("table");
        let first_tier_leverage = if table < 50 {
            // Built-in tables in the emulation hold one tier whose byte is the id.
            Some(table as u8)
        } else {
            get("tiers")
                .split(';')
                .next()
                .filter(|t| *t != "-")
                .map(|t| t.rsplit(',').next().unwrap().parse::<u8>().unwrap())
        };
        let now = ExchangeTime::from_words(words(get("now"))).expect(id);
        let context = OrderContext {
            user: [0x23; 20],
            markets: [(
                asset,
                OrderRisk {
                    first_tier_leverage,
                    account_gate: None,
                },
            )]
            .into(),
            band: 0.0,
            account_mode: 2,
            now,
            activation_time: now,
            activation_counter: 0,
            counter: 0,
            base_counter: 0,
        };
        let side = if get("side") == "0" { Side::Bid } else { Side::Ask };
        let got = ex.perp_price_allowed(asset, side, Px(num("price")), &context);
        let want = match result {
            "allow" => true,
            "deny" => false,
            other => panic!("{id}: unexpected result {other}"),
        };
        assert_eq!(got, Ok(want), "{id}");
        checked += 1;
    }
    assert_eq!((checked, panics), (188, 4));
}
