// Synthetic fixtures for the reconstructed serializers. No node execution.
#[cfg(test)]
mod cases {
    use super::*;
    #[cfg(all(not(json_profile), not(buffered)))]
    use direct::Tpsl;
    #[cfg(buffered)]
    use node115_alt_trading_action_serialize::types::Tpsl;
    #[cfg(not(json_profile))]
    use OrderTypeWire as Kind;

    fn fixstr(s: &str) -> Vec<u8> {
        assert!(s.len() < 32);
        let mut b = vec![0xa0 | s.len() as u8];
        b.extend(s.as_bytes());
        b
    }

    fn check(item: Kind, json: &str, msg: &[u8]) {
        let mut sink = Vec::new();
        let mut compact = serde_json::Serializer::new(&mut sink);
        item.serialize(&mut compact).unwrap();
        assert_eq!(sink, json.as_bytes());
        assert_eq!(rmp_serde::to_vec_named(&item).unwrap(), msg);
        #[cfg(buffered)]
        {
            let order = Order {
                asset: 7,
                is_buy: true,
                limit_px: 100_000_000,
                sz: 1,
                reduce_only: false,
                order_type: item,
                cloid: None,
            };
            let nest = Nest::Batch(Pair::Orders {
                orders: vec![order],
            });
            let expected = [
                r#"{"type":"Batch","Orders":{"orders":[{"a":7,"b":true,"p":"1","s":"0.00000001","r":false,"t":"#,
                json,
                "}]}}",
            ]
            .concat();
            assert_eq!(serde_json::to_vec(&nest).unwrap(), expected.as_bytes());
            let mut want = b"\x82\xa4type\xa5Batch\xa6Orders\x81\xa6orders\x91\x86\xa1a\x07\xa1b\xc3\xa1p\xa11\xa1s\xaa0.00000001\xa1r\xc2\xa1t".to_vec();
            want.extend(msg);
            assert_eq!(rmp_serde::to_vec_named(&nest).unwrap(), want);
        }
    }

    #[test]
    fn five_limit_variants() {
        for (tif, label) in [
            (Tif::Alo, "Alo"),
            (Tif::Ioc, "Ioc"),
            (Tif::Gtc, "Gtc"),
            (Tif::FrontendMarket, "FrontendMarket"),
            (Tif::LiquidationMarket, "LiquidationMarket"),
        ] {
            #[cfg(json_profile)]
            let tif = Time(tif);
            let mut want = b"\x81\xa5limit\x81\xa3tif".to_vec();
            want.extend(fixstr(label));
            let json = format!(r#"{{"limit":{{"tif":"{label}"}}}}"#);
            check(Kind::Limit { tif }, &json, &want);
        }
    }

    #[test]
    fn distinct_flags_and_price_boundaries() {
        for (trigger_px, value) in [
            (0, "0"),
            (1, "0.00000001"),
            (100_000_000, "1"),
            (120_030_000, "1.2003"),
            (i64::MAX as u64, "92233720368.54775807"),
        ] {
            for (tpsl, mode) in [(Tpsl::Tp, "tp"), (Tpsl::Sl, "sl")] {
                for is_market in [false, true] {
                    let trigger = Trigger {
                        trigger_px,
                        is_market,
                        tpsl,
                    };
                    let mut sink = Vec::new();
                    let mut pretty = serde_json::Serializer::pretty(&mut sink);
                    trigger.serialize(&mut pretty).unwrap();
                    let expected = format!(
                        "{{\n  \"isMarket\": {is_market},\n  \"triggerPx\": \"{value}\",\n  \"tpsl\": \"{mode}\"\n}}"
                    );
                    assert_eq!(sink, expected.as_bytes());
                    let json = format!(
                        r#"{{"trigger":{{"isMarket":{is_market},"triggerPx":"{value}","tpsl":"{mode}"}}}}"#
                    );
                    let mut want = b"\x81\xa7trigger\x83\xa8isMarket".to_vec();
                    want.push(0xc2 | u8::from(is_market));
                    want.extend(b"\xa9triggerPx");
                    want.extend(fixstr(value));
                    want.extend(b"\xa4tpsl");
                    want.extend(fixstr(mode));
                    let mut compact = b"\x81\xa7trigger\x93".to_vec();
                    compact.push(0xc2 | u8::from(is_market));
                    compact.extend(fixstr(value));
                    compact.extend(fixstr(mode));
                    let item = Kind::Trigger(trigger);
                    assert_eq!(rmp_serde::to_vec(&item).unwrap(), compact);
                    check(item, &json, &want);
                }
            }
        }
    }

    #[test]
    fn input_offsets_and_error_sizes() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Trigger, trigger_px), 0);
        assert_eq!(offset_of!(Trigger, is_market), 8);
        assert_eq!(offset_of!(Trigger, tpsl), 9);
        assert_eq!(size_of::<Trigger>(), 16);
        assert_eq!(size_of::<Kind>(), 16);
        assert_eq!(size_of::<serde_json::Error>(), 8);
        assert_eq!(size_of::<rmp_serde::encode::Error>(), 24);
    }

    #[test]
    #[should_panic(expected = "decimal overflow")]
    fn model_rejects_unsigned_overflow() {
        let _ = serde_json::to_vec(&Trigger {
            is_market: false,
            trigger_px: 1_u64 << 63,
            tpsl: Tpsl::Sl,
        });
    }
}
