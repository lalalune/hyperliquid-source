use node115_referral_code::index::vacant::*;
#[test]
fn allocation_boundaries() {
    let build = |code, key, value| rows([9; 20], code, 0, Copies { key, value });
    assert_eq!(build("", 0, 0).unwrap().referrer[32], 1);
    assert!(build("é", 5, 6).is_err());
    assert!(build("é", 7, 5).is_ok());
    assert!(build("é", 0, 5).is_err());
    assert!(build("é", 7, u64::MAX).is_err());
    assert!(build(&"a".repeat(101), 7, 200).is_err());
}
