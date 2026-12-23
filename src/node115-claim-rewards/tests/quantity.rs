use node115_claim_rewards::*;

#[test]
fn rejected_credit_still_has_a_quantity() {
    let meta = [Metadata {
        decimals: 2,
        width: 4,
    }; 2];
    let pair = (1, 12345);
    let mut balance = 7;
    credit_account(&mut balance, pair, 0, b"", &meta).unwrap();
    assert_eq!(balance, 7);
    assert_eq!(event_quantity(pair, &meta), Ok(1.2345));
    assert_eq!(event_quantity((2, 0), &meta), Err(Fault::MissingMetadata));
}

#[test]
fn event_uses_the_full_unsigned_amount() {
    let meta = [Metadata {
        decimals: 0,
        width: 0,
    }];
    assert_eq!(
        event_quantity((0, u64::MAX), &meta),
        Ok(18446744073709551616.0)
    );
}
