//! Offline perpetual fills through 0x4486790.
use exchange::{
    action_dispatch::accounts::AccountState,
    action_wire::user::orders::Builder,
    assets::{PerpAsset, Side},
    assets::{Px, Sz},
    clearinghouse::margin_user_state::MarginTier,
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
    },
    funding_settlement_user::Position,
    margin_acceptance::PositionTerms,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, OrderRecord},
    perp_match_entry::PerpMatchEntry,
    perp_match_fees::MatchFees,
    perp_match_size::{MakerStatus, OrderMatchSize},
    perp_order_ids::PerpBookOrder,
    perp_pretrade::PerpRiskOrder,
    perp_trade_limits::TradeTier,
    trading::OrderError,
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
    let users = [
        std::array::from_fn(|i| i as u8),
        std::array::from_fn(|i| i as u8 + 1),
        exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0],
        exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[1],
    ];
    for line in io::stdin().lock().lines() {
        let [key,side,maker,taker,lots,remaining,reduce,price,oracle,position,other,cash,balance,leverage,cap,maker_fee,taker_fee,mode,builder,scale,supplied,tags,maker_id,taker_id,isolated,maker_raw,taker_raw]:[i128;27]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let mut ex = registry();
        let asset = PerpAsset(key as u64);
        let side = Side::from_raw_byte(side as u8);
        let price = Px(price as u64);
        let maker = users[maker as usize];
        let taker = users[taker as usize];
        let ch = &mut ex
            .dex_registry
            .get_mut(Pdi(asset.pdi().0 as usize))
            .unwrap()
            .clearinghouse;
        ch.oracle_prices = vec![oracle as i64; 2];
        ch.margin.table_ids = vec![50; 2];
        ch.margin.trade_tiers.insert(
            50,
            vec![TradeTier {
                margin: MarginTier {
                    lower_bound: 0,
                    max_leverage: 25,
                    maintenance_deduction: 0,
                },
                cap: u64::try_from(cap).ok(),
            }],
        );
        for (user, pos, value, mode, raw) in [
            (maker, position, cash, isolated & 1, maker_raw),
            (taker, other, balance, isolated >> 1, taker_raw),
        ] {
            let account = ch.funding.accounts.entry(user).or_default();
            account.cross_balance = value as i64;
            account.positions.insert(
                asset.0,
                Position {
                    size: pos as i64,
                    margin_mode: mode as u8,
                    isolated_balance: raw as i64,
                    funding_accumulators: [0; 3],
                },
            );
            ch.margin.terms.insert(
                (user, asset),
                PositionTerms {
                    leverage: leverage as u32,
                    table_id: 50,
                },
            );
        }
        let order = PerpRiskOrder {
            asset,
            user: taker,
            lots: remaining as u64,
            price: price.0,
            side,
            immediate: false,
            crosses: true,
            risk_flag: false,
            reduce_only: false,
            tif: Tif::Gtc,
            timestamp: 0,
            client_id: (tags & 2 != 0).then(|| std::array::from_fn(|i| 16 + i as u8)),
            bid: 0,
        };
        let entry = PerpMatchEntry {
            pending: PerpBookOrder {
                builder: None,
                oid: taker_id as u64,
                order,
            },
            price,
            requested_lots: remaining as u64,
        };
        let maker = OrderRecord {
            tif: None,
            builder: None,
            oid: maker_id as u64,
            user: maker,
            side: side.opposite(),
            limit_px: price,
            sz: Sz(lots as u64),
            orig_sz: Sz(lots as u64),
            reduce_only: reduce != 0,
            timestamp: 0,
            cloid: (tags & 1 != 0).then(|| std::array::from_fn(|i| i as u8)),
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: vec![],
        };
        if scale == 1 {
            ch.fee_scales = Some(Default::default());
        }
        let mut accounts = AccountState::default();
        accounts.sub_accounts.default_rates =
            [taker_fee as f64 / 1e9, maker_fee as f64 / 1e9, 0., 0.];
        let m = Builder {
            builder: [0; 20],
            fee: 3,
            shares: vec![],
        };
        let t = Builder {
            builder: [0; 20],
            fee: 7,
            shares: vec![],
        };
        let fees = MatchFees {
            accounts: &accounts,
            mode: mode as u8,
            maker: (builder & 1 != 0).then_some(&m),
            taker: (builder & 2 != 0).then_some(&t),
        };
        let time = ExchangeTime::from_words([0x7fffd6de, 523, 71000]).unwrap();
        let out = if supplied != 0 {
            ex.check_perp_fill(
                &entry,
                &maker,
                OrderMatchSize {
                    maker: MakerStatus::Unchanged,
                    taker_error: None,
                    taker_lots: remaining as u64,
                    fill_lots: lots.min(remaining) as u64,
                },
                fees,
                time,
            )
        } else {
            ex.prepare_perp_match(&entry, &maker, remaining as u64, fees, time)
        }
        .unwrap();
        let tag = match out.taker_error {
            None => (1u64 << 63) | 27,
            Some(OrderError::Market { reason, .. }) => reason,
            e => panic!("{e:?}"),
        };
        print!(
            "{} {tag} {} {}",
            out.maker as u8,
            out.taker_lots,
            out.fill.is_some() as u8
        );
        if let Some(fill) = out.fill {
            let [a, b, c] = fill.time.words();
            print!(
                " {} {} {} {} {a} {b} {c} {}",
                fill.price,
                fill.asset.0,
                fill.lots,
                fill.notional,
                fill.taker_side.as_u8()
            );
            for participant in fill.sides {
                let hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
                let client = participant
                    .client_id
                    .map(|id| hex(&id))
                    .unwrap_or_else(|| "-".into());
                let fee = participant.builder.map_or(-1, |v| v.fee as i64);
                print!(
                    " {} {} {} {} {client} {fee}",
                    hex(&participant.user),
                    participant.before as u64,
                    participant.oid,
                    participant.client_id.is_some() as u8
                );
            }
        }
        println!();
    }
}
