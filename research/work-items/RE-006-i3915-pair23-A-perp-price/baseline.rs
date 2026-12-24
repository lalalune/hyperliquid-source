//! Copy to the pinned base's tests directory for the pre-change comparison only.
use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::{Book, InsertError, InsertOrderRequest, OrderStatus, UnboundedRiskOracle};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-006-i3915-pair23-A-perp-price/vectors.tsv");

#[test]
fn before_price_callback() {
    let mut name = "";
    let mut book = Book::new();
    let mut oracle = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    let mut differences = 0;
    for line in VECTORS.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        if row[0] != name {
            name = row[0];
            book = Book::new();
            oracle = UnboundedRiskOracle::default();
        }
        let oid = row[1].parse().unwrap();
        let request = InsertOrderRequest {
            oid,
            user: [match row[2] {
                "A" => 0x91,
                "B" => 0x23,
                "C" => 0x57,
                "E" => 0x69,
                _ => unreachable!(),
            }; 20],
            side: if row[3] == "1" { Side::Ask } else { Side::Bid },
            limit_px: Px(row[4].parse().unwrap()),
            sz: Sz(row[5].parse().unwrap()),
            tif: match row[6] {
                "0" => Tif::Alo,
                "1" => Tif::Ioc,
                "2" => Tif::Gtc,
                _ => unreachable!(),
            },
            timestamp: 1_735_689_625_000,
            reduce_only: false,
            cloid: None,
            builder: None,
        };
        let reply = match book.insert_order(request, &mut oracle, &mut sink) {
            Ok(out) => format!(
                "ok:{oid}:{}",
                u8::from(matches!(out.status, OrderStatus::Resting { .. }))
            ),
            Err(InsertError::BadAloPx { .. }) => "err:6".to_string(),
            Err(InsertError::IocCancel) => "err:8".to_string(),
            other => panic!("{other:?}"),
        };
        let total = book.total_sz().raw();
        if row[8] != reply || row[12] != total.to_string() {
            differences += 1;
            println!(
                "{name}/{oid} base={reply},{total} target={},{}",
                row[8], row[12]
            );
        }
    }
    assert_eq!(differences, 18);
}
