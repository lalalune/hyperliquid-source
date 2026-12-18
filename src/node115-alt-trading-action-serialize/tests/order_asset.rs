use node115_alt_trading_action_serialize::{
    types::{Order, OrderTypeWire, OrderWireSerde, Tif},
    vote_global::AssetWire,
};

#[test]
fn buffered_order_wraps_the_full_asset_in_asset_wire() {
    for asset in [0, 7, u32::MAX] {
        let order = Order {
            asset,
            is_buy: false,
            limit_px: 1,
            sz: 1,
            reduce_only: false,
            order_type: OrderTypeWire::Limit { tif: Tif::Gtc },
            cloid: None,
        };
        // JSON flattens both newtypes. Check the buffered field before that step.
        let AssetWire(inner) = OrderWireSerde::from(order.clone()).a;
        assert_eq!(inner, asset);
        assert_eq!(serde_json::to_value(order).unwrap()["a"], asset);
    }
}
