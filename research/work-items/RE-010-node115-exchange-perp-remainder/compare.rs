//! Ordinary remainder after maker cleanup on node #115.
use exchange::{
    assets::{NoopOverflowSink, PerpAsset, Px, Side, Sz},
    clock::ExchangeTime,
    dex_registry::{registry::Pdi, schema::DexMetadata},
    orchestrator::Exchange,
    orderbook::tif_name_codec::Tif,
    perp_match_entry::{MatchBands, PerpMatchEntry},
    perp_order_ids::PerpBookOrder,
    perp_pretrade::PerpRiskOrder,
    perp_remainder::{PerpDisposition, PerpRemainder},
    perp_rest_risk::TradeLimits,
    trading::{OrderContext, OrderError, OrderRisk},
};
use std::io::{self, BufRead};

fn main() {
    let asset = PerpAsset(0);
    let user = std::array::from_fn(|i| i as u8);
    let now = ExchangeTime::MAX;
    let context = OrderContext {
        user,
        markets: [(
            asset,
            OrderRisk {
                first_tier_leverage: Some(10),
                account_gate: None,
            },
        )]
        .into(),
        band: 0.1,
        account_mode: 2,
        now,
        activation_time: now,
        counter: 0,
        activation_counter: 0,
        base_counter: 0,
    };
    for line in io::stdin().lock().lines() {
        let [side,lots,requested,remaining,traded,fills,rest,count,allowed,risk,reduce,oid,price]:[u64;13]=
   line.unwrap().split_whitespace().map(|v|v.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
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
        ex.open_orders.counts.insert(user, count);
        let ch = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
        ch.oracle_prices = vec![price as i64];
        let reference = if allowed == 1 {
            price
        } else if side == 1 {
            price * 2
        } else {
            price / 2
        };
        ch.order_caps.reference_prices.insert(asset, reference);
        ch.match_bands.insert(
            asset,
            MatchBands {
                normal: Some(0.1),
                ..Default::default()
            },
        );
        let order = PerpRiskOrder {
            user,
            asset,
            lots,
            price,
            side: Side::from_raw_byte(side as u8),
            immediate: rest == 0,
            crosses: true,
            risk_flag: false,
            reduce_only: reduce != 0,
            tif: if rest == 0 { Tif::Ioc } else { Tif::Gtc },
            timestamp: 60000,
            client_id: None,
            bid: 0,
        };
        let entry = PerpMatchEntry {
            pending: PerpBookOrder { oid, order, builder: None },
            price: Px(49000),
            requested_lots: requested,
        };
        let after = PerpRemainder {
            remaining: Sz(remaining),
            traded: Sz(traded),
            has_fills: fills > 0,
            rest: rest != 0,
        };
        let mut seen = [0; 5];
        let outcome = ex.finish_perp_remainder(
            entry,
            after,
            &context,
            |_, candidate| {
                let next = candidate.pending.order;
                seen = [
                    next.lots,
                    candidate.requested_lots,
                    candidate.price.0,
                    next.side.as_u8() as u64,
                    next.reduce_only as u64,
                ];
                Ok(TradeLimits {
                    first: if risk == 0 { remaining } else { 0 },
                    second: if risk == 4 { remaining } else { 0 },
                })
            },
            &mut NoopOverflowSink,
            |_| {},
        );
        for val in seen {
            print!("{val} ");
        }
        let (rested, active, original, unfilled, tag, code) = match outcome {
            Err(OrderError::Market { reason, .. }) => {
                println!("{reason}");
                continue;
            }
            Err(e) => panic!("{e:?}"),
            Ok(PerpDisposition::Resting(record)) => {
                let book = ex.perp_books.get(&asset).unwrap();
                let r = book.get_order(oid).unwrap();
                (
                    1,
                    book.total_sz().0,
                    r.orig_sz.0,
                    0,
                    record.prefix[0].unwrap(),
                    0,
                )
            }
            Ok(PerpDisposition::Closed { unfilled }) => (0, 0, 0, unfilled.0, 3, 1),
        };
        println!(
            "0 {oid} {fills} {rested} {} {active} {original} {unfilled} {tag} {code}",
            ex.open_orders.counts[&user]
        );
    }
}
