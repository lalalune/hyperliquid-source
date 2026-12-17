#[path = "../../../../src/node115-date-time-display/src/ack_batch.rs"]
mod ack_batch;
#[path = "../../../../src/node115-date-time-display/src/ack_codec.rs"]
mod ack_codec;
#[path = "../../../../src/node115-date-time-display/src/ack_document.rs"]
mod ack_document;
#[path = "../../../../src/node115-date-time-display/src/bug_ack.rs"]
mod bug_ack;
#[allow(unused_attributes)]
#[path = "../../../../src/node115-date-time-display/src/token_stamp.rs"]
mod token_stamp;
use ack_codec::{DecodeError, decode_ack_file, foundation_extension_eq};
use std::path::Path;

fn main() {
    let mut comparisons = 0;
    for n in [1, 3, 15, 16, 17, 31, 32, 33, 64] {
        let mut a = vec![b'r'; n];
        for i in 0..n {
            for b in 0..=255 {
                a[i] = b;
                let mut other = vec![b'R'; n];
                assert_eq!(
                    foundation_extension_eq(&a, &other),
                    matches!(b, b'r' | b'R')
                );
                other[i] = b;
                assert!(foundation_extension_eq(&a, &other));
                assert!(!foundation_extension_eq(&a, &other[1..]));
                comparisons += 3;
            }
            a[i] = b'r';
        }
    }
    let json = br#"[["loc","2024-01-01T00:00:00"]]"#;
    let seq = b"\x91\x92\xa3loc\xb32024-01-01T00:00:00";
    let map = b"\x91\x82\xb0last_seen_before\xb32024-01-01T00:00:00\xadcode_location\xa3loc";
    let expected = decode_ack_file(Path::new("a.json"), json).unwrap();
    let mut cuts = 0;
    for ext in ["rmp", "rmP", "rMp", "rMP", "Rmp", "RmP", "RMp", "RMP"] {
        let name = format!("tracker.json.{ext}");
        let p = Path::new(&name);
        assert!(matches!(
            decode_ack_file(p, json),
            Err(DecodeError::Binary(_))
        ));
        for bytes in [&seq[..], &map[..]] {
            let got = decode_ack_file(p, bytes).unwrap();
            assert_eq!(got, expected);
            assert_eq!(got.capacity(), 1);
            for end in 0..bytes.len() {
                assert!(matches!(
                    decode_ack_file(p, &bytes[..end]),
                    Err(DecodeError::Binary(_))
                ));
                cuts += 1;
            }
            for b in 0..=255 {
                let mut v = bytes.to_vec();
                v.push(b);
                assert_eq!(decode_ack_file(p, &v).unwrap(), expected);
            }
        }
    }
    for path in [
        "a",
        ".rmp",
        "a.rmp.",
        "a.rmp.json",
        "a.rm",
        "a.rmpx",
        "a.rmp/b",
        "a.rｍp",
    ] {
        let p = Path::new(path);
        assert_eq!(decode_ack_file(p, json).unwrap(), expected);
        assert!(matches!(decode_ack_file(p, seq), Err(DecodeError::Text(_))));
        assert!(matches!(
            decode_ack_file(p, b"[]x"),
            Err(DecodeError::Json(_))
        ));
    }
    let p = Path::new("a.rmp");
    for n in [0, 1, 4, 5, 257, 26214, 26215] {
        let mut input = vec![0xdc];
        input.extend_from_slice(&(n as u16).to_be_bytes());
        input.extend(seq[1..].repeat(n));
        let records = decode_ack_file(p, &input).unwrap();
        assert_eq!(records.len(), n);
        assert_eq!(records.capacity(), if n > 26214 { 52428 } else { n });
        assert!(records.iter().all(|r| r == &expected[0]));
        if n > 0 {
            input.pop();
            assert!(decode_ack_file(p, &input).is_err());
        }
    }
    for depth in [29, 30] {
        let mut nested = map.to_vec();
        nested[1] = 0x83;
        nested.extend(b"\xa1x");
        nested.extend(vec![0x91; depth]);
        nested.push(0xc0);
        let got = decode_ack_file(p, &nested);
        if depth == 29 {
            assert_eq!(got.unwrap(), expected)
        } else {
            assert!(matches!(
                got,
                Err(DecodeError::Binary(
                    rmp_serde::decode::Error::DepthLimitExceeded
                ))
            ));
        }
    }
    println!(
        "{comparisons} comparator assertions, 8 binary and 8 JSON routes, {cuts} truncated inputs, 4096 suffixes, 7 capacities, 2 depth limits passed"
    );
}
