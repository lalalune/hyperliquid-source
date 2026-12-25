use exchange::assets::{NoopOverflowSink, PerpAsset, Px, Side, SpotAsset, Sz};
use exchange::orchestrator::Exchange;
use exchange::orderbook::{tif_name_codec::Tif, InsertOrderRequest, UnboundedRiskOracle};
use exchange::perp_modify::{ModifyTarget, PerpModifyError};
use exchange::spot_modify::SpotModifyError;
use exchange::spot_orders::SpotOrder;
use exchange::trading::{OrderError, PerpOrder, PreparedType};

#[test]
fn spot_modify_target_rejects_trigger_orders_when_always_is_true() {
    let user = [0x11; 20];
    let asset = SpotAsset(0);
    let mut ex = Exchange::new();
    ex.spot_orders
        .books
        .entry(asset)
        .or_default()
        .insert_order(
            InsertOrderRequest {
                oid: 100,
                user,
                side: Side::Bid,
                limit_px: Px(1_000),
                sz: Sz(10),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
                builder: None,
            },
            &mut UnboundedRiskOracle::default(),
            &mut NoopOverflowSink,
        )
        .unwrap();

    let mut trigger = SpotOrder {
        asset,
        side: Side::Bid,
        price: 1_000,
        lots: 10,
        reduce_only: false,
        order_type: PreparedType::Trigger {
            price: 1_000,
            market: false,
            kind: 0,
        },
        client_id: None,
    };

    // Status 0x104 of 0x555d81a, before the lookup of the old order
    // (RE-006-i3915-spot-trigger-modify).
    assert_eq!(
        ex.spot_modify_target(&user, ModifyTarget::Oid(100), &mut trigger, true),
        Err(SpotModifyError::Order(OrderError::UnsupportedSpot(
            "Placing trigger orders"
        )))
    );
    assert_eq!(
        ex.spot_modify_target(&user, ModifyTarget::Oid(999), &mut trigger, true),
        Err(SpotModifyError::Order(OrderError::UnsupportedSpot(
            "Placing trigger orders"
        )))
    );
}

#[test]
fn perp_modify_target_places_trigger_order_when_missing_and_always_is_true() {
    let user = [0x22; 20];
    let ex = Exchange::new();
    let mut trigger = PerpOrder {
        asset: PerpAsset(0),
        side: Side::Bid,
        price: 1_000,
        lots: 10,
        reduce_only: false,
        order_type: PreparedType::Trigger {
            price: 1_000,
            market: false,
            kind: 0,
        },
        client_id: None,
    };

    // Node #115 places a trigger order with `always` and no old order
    // (RE-006-i3915-trigger-modify, scenario limit_to_trigger); without
    // `always` the missing order is 0x3b.
    assert_eq!(
        ex.perp_modify_target(&user, ModifyTarget::Oid(999), &mut trigger, true),
        Ok(None)
    );
    assert_eq!(
        ex.perp_modify_target(&user, ModifyTarget::Oid(999), &mut trigger, false),
        Err(PerpModifyError::NotFound)
    );
}
