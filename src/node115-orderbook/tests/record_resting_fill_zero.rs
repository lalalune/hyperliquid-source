use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, InsertOrderRequest};

#[test]
fn zero_lot_resting_fill_does_not_move_last_trade_px() {
    let mut book = Book::new();
    let mut sink = RecordingOverflowSink::default();
    let ask = InsertOrderRequest {
        oid: 1,
        user: [0x01; 20],
        side: Side::Ask,
        limit_px: Px(100),
        sz: Sz(10),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1_000,
        cloid: None,
        builder: None,
    };
    book.append_resting(&ask, Sz(10), None, &mut sink).unwrap();
    book.set_last_trade_px(Px(55));

    // Nothing settled, so the resting size is reported unchanged and the
    // last-trade price stays where the previous trade left it.
    assert_eq!(book.record_resting_fill(1, Sz(0), &mut sink), Some(Sz(10)));
    assert_eq!(book.last_trade_px(), Some(Px(55)));
    assert_eq!(book.get_order(1).map(|order| order.sz), Some(Sz(10)));
    assert_eq!(book.record_resting_fill(99, Sz(0), &mut sink), None);

    // A real fill still records the trade at the resting price.
    assert_eq!(book.record_resting_fill(1, Sz(4), &mut sink), Some(Sz(6)));
    assert_eq!(book.last_trade_px(), Some(Px(100)));
}
