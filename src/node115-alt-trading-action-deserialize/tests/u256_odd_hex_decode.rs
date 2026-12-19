use node115_alt_trading_action_deserialize::bytes::U256;
use node115_alt_trading_action_deserialize::types::Signature;

#[test]
fn odd_length_hex_u256_decodes_exact_value_without_truncation() {
    assert_eq!(
        serde_json::from_str::<U256>(r#""0x0""#).unwrap().0 .0,
        [0, 0, 0, 0]
    );
    assert_eq!(
        serde_json::from_str::<U256>(r#""0x1""#).unwrap().0 .0,
        [1, 0, 0, 0]
    );
    assert_eq!(
        serde_json::from_str::<U256>(r#""0x102""#).unwrap().0 .0,
        [0x102, 0, 0, 0]
    );
    let max_63 = format!(r#""0x{}""#, "f".repeat(63));
    assert_eq!(
        serde_json::from_str::<U256>(&max_63).unwrap().0 .0,
        [u64::MAX, u64::MAX, u64::MAX, 0x0fff_ffff_ffff_ffff]
    );

    let sig: Signature = serde_json::from_str(r#"{"r":"0x123","s":"0x7","v":27}"#).unwrap();
    assert_eq!(sig.r.0 .0, [0x123, 0, 0, 0]);
    assert_eq!(sig.s.0 .0, [0x7, 0, 0, 0]);
    assert_eq!(sig.v, 27);
}
