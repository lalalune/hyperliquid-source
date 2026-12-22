use node115_alt_trading_action_serialize::types::{Cloid, Order, OrderTypeWire, Tif};
use serde::__private229::ser::content::{Content, ContentSerializer};
use serde::Serialize;

fn main() {
    let original = std::env::args().nth(1).unwrap() == "original";
    let digits = std::env::var("TARGET_DIGITS").unwrap().into_bytes();
    let mut cases = vec![
        None,
        Some([0; 16]),
        Some([255; 16]),
        Some(*b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"),
    ];
    for pos in 0..16 {
        for value in 1..=255 {
            let mut id = [0; 16];
            id[pos] = value;
            cases.push(Some(id));
        }
    }
    let mut named = 0;
    for (i, id) in cases.iter().copied().enumerate() {
        let order = Order {
            asset: u32::MAX,
            is_buy: true,
            limit_px: 1,
            sz: 100_000_000,
            reduce_only: false,
            order_type: OrderTypeWire::Limit { tif: Tif::Gtc },
            cloid: id.map(Cloid),
        };
        let json = serde_json::to_value(&order).unwrap();
        let buf = order
            .serialize(ContentSerializer::<serde_json::Error>::new())
            .unwrap();
        let Content::Struct("OrderWireSerde", mut fields) = buf else {
            panic!("order")
        };
        let keys: String = fields.iter().map(|f| f.0).collect();
        let Some(bytes) = id else {
            assert_eq!(keys, "abpsrt");
            assert!(json.get("c").is_none());
            continue;
        };
        assert_eq!(keys, "abpsrtc");
        let (_, Content::Some(inner)) = fields.pop().unwrap() else {
            panic!("option")
        };
        let text = match *inner {
            Content::NewtypeStruct("Cloid", value) if !original => {
                named += 1;
                *value
            }
            Content::String(_) if original => *inner,
            _ => panic!("wrong inner representation"),
        };
        let Content::String(s) = text else {
            panic!("string")
        };
        let mut expected = String::from("0x");
        for b in bytes {
            expected.push(digits[usize::from(b >> 4)] as char);
            expected.push(digits[usize::from(b & 15)] as char);
        }
        assert_eq!(s, expected);
        assert_eq!(json["c"], s);
        if i == 3 {
            println!("original={original} keys={keys} c={s}");
        }
    }
    println!(
        "orders={} named={named} absent=1 JSON and text OK",
        cases.len()
    );
}
