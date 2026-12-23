//! decode::scaled keeps the #115 reader. The overflow and sign checks of 9f2f97903f were reverted on
//! 2026-12-22: with them (and the other three decoder edits of 2026-12-19) the RE-010-alt-action-deserializers
//! rebuild lost 8 registered #115 windows; with all four reverted it reproduces the stored bodies again.
use node115_alt_trading_action_deserialize::decode::scaled;

#[test]
fn scaled_reads_like_115() {
    assert_eq!(scaled("184467440737.09551615"), Ok(u64::MAX));
    assert_eq!(scaled("1.05"), Ok(105_000_000));
    // u64::from_str takes a leading plus, so the fraction +5 pads to 5000000.
    assert_eq!(scaled("1.+5"), Ok(105_000_000));
    assert!(scaled("1.123456789").is_err());
}
