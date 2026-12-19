use node115_alt_trading_action_deserialize::Action;
use node115_alt_trading_action_deserialize::decode::scaled;

#[test]
fn scaled_rejects_overflow_and_signed_fraction_without_panicking() {
    // Exact u64::MAX boundary still succeeds.
    assert_eq!(scaled("184467440737.09551615"), Ok(u64::MAX));

    // Multiplication overflow (whole * 100_000_000 > u64::MAX) must return Err, not panic.
    assert!(scaled("184467440738").is_err());

    // Addition overflow (whole * 100_000_000 + part == u64::MAX + 1) must return Err, not panic.
    assert!(scaled("184467440737.09551616").is_err());

    // Signed fractional part must not be padded and accepted as 1.05.
    assert!(scaled("1.+5").is_err());

    // End-to-end untrusted wire Action JSON must return a serde_json Error, not panic.
    let overflowing_order = r#"{"type":"order","orders":[{"a":0,"b":true,"p":"184467440738","s":"1","r":false,"t":{"limit":{"tif":"Gtc"}}}],"grouping":"na"}"#;
    assert!(serde_json::from_str::<Action>(overflowing_order).is_err());
}
