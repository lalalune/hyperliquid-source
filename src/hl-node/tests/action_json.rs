//! The JSON of actions that the reconstructed #115 writer gives is read back by
//! the reconstructed reader. They are two crates with types of their own.

use hl_node::node115_alt_trading_action_deserialize as reader;
use hl_node::node115_alt_trading_action_serialize as writer;

fn read(json: &[u8]) -> Result<reader::Action, String> {
    serde_json::from_slice(json).map_err(|error| error.to_string())
}

fn write(action: &writer::Action) -> Vec<u8> {
    writer::to_json(action).unwrap()
}

#[test]
fn orders_keep_their_fields() {
    use writer::types::*;
    let order = |limit_px, sz, order_type, cloid| Order {
        asset: 7,
        is_buy: true,
        limit_px,
        sz,
        reduce_only: false,
        order_type,
        cloid,
    };
    let trigger = Trigger { is_market: true, trigger_px: 1, tpsl: Tpsl::Sl };
    let json = write(&writer::Action::Order(writer::payloads::OrderAction {
        orders: vec![
            order(1_250_000_000, 100_000_000, OrderTypeWire::Limit { tif: Tif::Gtc }, None),
            order(i64::MAX as u64, 1, OrderTypeWire::Trigger(trigger), Some(Cloid([0x1f; 16]))),
        ],
        grouping: GroupingSerde::P(PriorityRate(5)),
        builder: None,
    }));
    let reader::Action::Order(read) = read(&json).unwrap() else { panic!("another action") };
    let [first, second] = &read.orders[..] else { panic!("{} orders", read.orders.len()) };
    assert_eq!((first.asset, first.is_buy, first.reduce_only), (7, true, false));
    assert_eq!((first.limit_px, first.sz, first.cloid.is_none()), (1_250_000_000, 100_000_000, true));
    assert!(matches!(first.order_type, reader::types::OrderTypeWire::Limit { tif: reader::types::Tif::Gtc }));
    // The largest value with eight decimals, and the smallest.
    assert_eq!((second.limit_px, second.sz), (i64::MAX as u64, 1));
    let reader::types::OrderTypeWire::Trigger(trigger) = &second.order_type else { panic!("a limit") };
    assert!(trigger.is_market && matches!(trigger.tpsl, reader::types::Tpsl::Sl));
    assert_eq!(trigger.trigger_px, 1);
    assert_eq!(second.cloid.as_ref().unwrap().0.0, [0x1f; 16]);
    assert!(matches!(read.grouping, reader::types::GroupingSerde::P(reader::types::PriorityRate(5))));
    assert!(read.builder.is_none());
}

#[test]
fn margin_requests_keep_their_sign_and_omitted_flags_are_false() {
    use writer::payloads::{CancelAction, UpdateIsolatedMarginAction};
    use writer::types::{Asset, Cancel, Oid, Plain};
    for ntli in [i64::MIN, -1, 0, i64::MAX] {
        let action = UpdateIsolatedMarginAction { asset: Asset(3), is_buy: false, ntli: Plain(ntli) };
        let json = write(&writer::Action::UpdateIsolatedMargin(action));
        let reader::Action::UpdateIsolatedMargin(read) = read(&json).unwrap() else { panic!("another action") };
        assert_eq!((read.asset.0, read.is_buy, read.ntli.0), (3, false, ntli));
    }
    for f in [false, true] {
        let cancels = writer::unvalidated::UnvalidatedCollection(vec![Cancel { a: Asset(1), o: Oid(2) }]);
        let json = write(&writer::Action::Cancel(CancelAction { cancels, f }));
        assert_eq!(json.windows(3).any(|w| w == b"\"f\""), f);
        let reader::Action::Cancel(read) = read(&json).unwrap() else { panic!("another action") };
        assert_eq!((read.cancels.0[0].a.0, read.cancels.0[0].o.0, read.f), (1, 2, f));
    }
}

#[test]
fn altered_json_is_refused() {
    use writer::types::{Asset, Plain};
    let action = writer::payloads::UpdateIsolatedMarginAction { asset: Asset(3), is_buy: true, ntli: Plain(5) };
    let json = String::from_utf8(write(&writer::Action::UpdateIsolatedMargin(action))).unwrap();
    assert!(read(json.as_bytes()).is_ok());
    for (from, to, error) in [
        ("\"asset\"", "\"assets\"", "unknown field `assets`"),
        (",\"isBuy\":true", "", "missing field `isBuy`"),
        ("updateIsolatedMargin", "updateMargin", "unknown variant `updateMargin`"),
        ("5}", "9223372036854775808}", "invalid value"),
        ("5}", "5", "EOF"),
    ] {
        let altered = json.replacen(from, to, 1);
        assert_ne!(altered, json, "{from}");
        let got = read(altered.as_bytes()).err().unwrap_or_else(|| panic!("{altered} was read"));
        assert!(got.contains(error), "{altered}: {got}");
    }
}
