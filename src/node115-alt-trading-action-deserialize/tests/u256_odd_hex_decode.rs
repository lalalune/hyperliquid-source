//! HexBytes keeps the #115 reader: pairs of digits from the left. The odd-length rewrite of 70aab5258d
//! was reverted on 2026-12-22 because, with it (and the other three decoder edits of 2026-12-19), the
//! RE-010-alt-action-deserializers rebuild lost 8 registered #115 windows; with all four reverted it
//! reproduces the stored bodies again.
use node115_alt_trading_action_deserialize::bytes::U256;
use node115_alt_trading_action_deserialize::types::Signature;

#[test]
fn even_length_hex_u256_decodes_exact_value() {
    assert_eq!(serde_json::from_str::<U256>(r#""0x00""#).unwrap().0 .0, [0, 0, 0, 0]);
    assert_eq!(serde_json::from_str::<U256>(r#""0x01""#).unwrap().0 .0, [1, 0, 0, 0]);
    assert_eq!(serde_json::from_str::<U256>(r#""0x0102""#).unwrap().0 .0, [0x102, 0, 0, 0]);
    let max = format!(r#""0x{}""#, "f".repeat(64));
    assert_eq!(serde_json::from_str::<U256>(&max).unwrap().0 .0, [u64::MAX; 4]);
    let sig: Signature =
        serde_json::from_str(r#"{"r":"0x0123","s":"0x07","v":27}"#).unwrap();
    assert_eq!(sig.r.0 .0, [0x123, 0, 0, 0]);
    assert_eq!(sig.s.0 .0, [0x7, 0, 0, 0]);
    assert_eq!(sig.v, 27);
}
