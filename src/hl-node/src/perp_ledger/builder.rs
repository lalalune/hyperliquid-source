//! #115 perpetual order core projection. See RE-010-node115-exchange-perp-match-entry/maker-shares-3919.

use node115_orderbook::slab::OrderBuilder;
use serde::{Deserialize, Deserializer, de::Error};

#[derive(Deserialize)]
struct Core {
    #[serde(rename = "b", alias = "i")]
    builder: Option<Builder>,
}

#[derive(Deserialize)]
struct Builder {
    #[serde(rename = "b", deserialize_with = "address")]
    recipient: [u8; 20],
    #[serde(rename = "f")]
    fee: u64,
    #[serde(rename = "s", default)]
    shares: Vec<Share>,
}

#[derive(Deserialize)]
struct Share {
    #[serde(rename = "b", deserialize_with = "address")]
    recipient: [u8; 20],
    #[serde(rename = "s")]
    share: u64,
}

fn address<'de, D: Deserializer<'de>>(input: D) -> Result<[u8; 20], D::Error> {
    let text = String::deserialize(input)?;
    let digits = text.strip_prefix("0x").unwrap_or(&text);
    if digits.len() != 40 {
        return Err(D::Error::custom("expected 40 address digits"));
    }
    // 0x3fbc2e3 checks the byte count before 0x2eabce0 skips whitespace.
    // Only complete pairs are stored in the zeroed destination (0x40b212b).
    let mut out = [0; 20];
    let mut high = 0;
    let hex = digits
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'));
    for (index, byte) in hex.enumerate() {
        let digit = (byte as char)
            .to_digit(16)
            .ok_or_else(|| D::Error::custom("invalid address digit"))? as u8;
        if index % 2 == 0 {
            high = digit << 4;
        } else {
            out[index / 2] = high | digit;
        }
    }
    Ok(out)
}

/// Read only the optional builder from an occupied order's JSON `c` object.
/// Other core fields are ignored. This does not validate a whole order or
/// decode the engine's local binary OrderRow, which omits this field.
pub fn builder_from_json_core(json: &[u8]) -> serde_json::Result<Option<OrderBuilder>> {
    // A positional core has different field offsets from this projection.
    if !json.trim_ascii_start().starts_with(b"{") {
        return Err(serde_json::Error::custom("expected order core object"));
    }
    let core: Core = serde_json::from_slice(json)?;
    Ok(core.builder.map(|builder| OrderBuilder {
        recipient: builder.recipient,
        fee: builder.fee,
        shares: builder
            .shares
            .into_iter()
            .map(|s| (s.recipient, s.share))
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0xabababababababababababababababababababab";

    #[test]
    fn preserves_order_repeated_recipients_and_full_words() {
        let json = br#"{"b":{"b":"0xabababababababababababababababababababab",
            "f":18446744073709551615,"s":[
            {"b":"0x0202020202020202020202020202020202020202","s":0},
            {"s":18446744073709551615,"b":"0303030303030303030303030303030303030303"},
            {"b":"0x0202020202020202020202020202020202020202","s":7}]}}"#;
        assert_eq!(
            builder_from_json_core(json).unwrap(),
            Some(OrderBuilder {
                recipient: [0xab; 20],
                fee: u64::MAX,
                shares: vec![([2; 20], 0), ([3; 20], u64::MAX), ([2; 20], 7)],
            })
        );
    }

    #[test]
    fn omission_and_null_differ_from_present_empty() {
        for json in [
            r#"{}"#,
            r#"{"b":null}"#,
            r#"{"i":null}"#,
            r#"{"B":1,"builder":2}"#,
        ] {
            assert_eq!(builder_from_json_core(json.as_bytes()).unwrap(), None);
        }
        for json in [
            format!(r#"{{"b":{{"b":"{A}","f":0}}}}"#),
            format!(r#"{{"i":{{"s":[],"f":0,"b":"{A}"}}}}"#),
        ] {
            assert_eq!(
                builder_from_json_core(json.as_bytes()).unwrap(),
                Some(OrderBuilder {
                    recipient: [0xab; 20],
                    fee: 0,
                    shares: vec![],
                })
            );
        }
    }

    #[test]
    fn address_width_precedes_hex_decoding() {
        let json = |address: &str| format!(r#"{{"b":{{"b":"{address}","f":1}}}}"#);
        let mixed = "01aB".repeat(10);
        for invalid in [
            &mixed[1..],
            &format!("{mixed}0"),
            &format!("0X{mixed}"),
            &format!("g{}", &mixed[1..]),
        ] {
            assert!(builder_from_json_core(json(invalid).as_bytes()).is_err());
        }
        let spaced = format!("{}a ", "01aB".repeat(9) + "01");
        let builder = builder_from_json_core(json(&spaced).as_bytes())
            .unwrap()
            .unwrap();
        let mut expected = [0; 20];
        expected[..19].copy_from_slice(&[1, 0xab].repeat(10)[..19]);
        assert_eq!(builder.recipient, expected);
    }

    #[test]
    fn positional_children_still_require_both_share_fields() {
        let json = format!(r#"{{"b":["{A}",1,[["{A}",2]]]}}"#);
        let builder = builder_from_json_core(json.as_bytes()).unwrap().unwrap();
        assert_eq!(builder.shares, vec![([0xab; 20], 2)]);
        let short = format!(r#"{{"b":["{A}",1,[["{A}"]]]}}"#);
        assert!(builder_from_json_core(short.as_bytes()).is_err());
    }

    #[test]
    fn rejects_ambiguous_incomplete_or_out_of_range_input() {
        for json in [
            "[]",
            "null",
            "{}{}",
            r#"{"b":null,"i":null}"#,
            r#"{"b":{}}"#,
            r#"{"b":{"b":"1234","f":0}}"#,
            r#"{"b":{"f":0}}"#,
        ] {
            assert!(builder_from_json_core(json.as_bytes()).is_err(), "{json}");
        }
        for fields in [
            r#""f":0,"f":1"#,
            r#""f":-1"#,
            r#""f":1.5"#,
            r#""f":"1""#,
            r#""f":18446744073709551616"#,
            r#""f":0,"s":null"#,
            r#""f":0,"s":[],"s":[]"#,
            r#""f":0,"s":[{"s":1}]"#,
            r#""f":0,"s":[{"b":"A"}]"#,
            r#""s":[]"#,
        ] {
            let json = format!(r#"{{"b":{{"b":"{A}",{fields}}}}}"#);
            assert!(builder_from_json_core(json.as_bytes()).is_err(), "{json}");
        }
        for suffix in [
            "",
            r#","s":0,"s":1"#,
            r#","s":18446744073709551616"#,
            r#","s":-1"#,
        ] {
            let json = format!(r#"{{"b":{{"b":"{A}","f":1,"s":[{{"b":"{A}"{suffix}}}]}}}}"#);
            assert!(builder_from_json_core(json.as_bytes()).is_err(), "{json}");
        }
    }
}
