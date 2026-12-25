#[path = "../../RE-005-node115-serialization-addr20-u64-decode/harness/pair.rs"]
mod pair;
use bincode_fork::*;

#[test]
fn record_boundaries() {
    let wire: [u8; 29] = std::array::from_fn(|i| if i == 20 { 253 } else { i as u8 });
    for cut in 0..=29 {
        for limit in [19, 20, 27, 28] {
            let mut d = DecoderImpl {
                config: Configuration { limit: Some(limit) },
                bytes_read: 0,
                reader: SliceReader { slice: &wire[..cut] },
            };
            let r = pair::dg(&mut d);
            let prefix = limit >= 20 && cut >= 20;
            assert_eq!(d.bytes_read, if prefix { 28 } else { 20 });
            let consumed = match (limit, cut) {
                (19, _) => 0,
                (_, 0..=19) => 0,
                (20 | 27, _) | (_, 20) => 20,
                (_, 21..=28) => 21,
                _ => 29,
            };
            assert_eq!(d.reader.slice, &wire[consumed..cut]);
            if limit < 20 || (prefix && limit < 28) {
                assert!(matches!(r, Err(DecodeError::LimitExceeded)));
            } else if cut < 29 {
                let missing = if cut < 20 { 20 - cut } else if cut == 20 { 1 } else { 29 - cut };
                assert!(matches!(r, Err(DecodeError::UnexpectedEnd { additional }) if additional == missing));
            } else {
                let value = r.unwrap();
                assert_eq!(value.a.0.0, wire[..20]);
                assert_eq!(value.n, 0x1c1b1a1918171615);
            }
        }
    }
}
