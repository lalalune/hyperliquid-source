use evm::address_reads::vault_quote::{lending_quote, QuoteError::*, Side::*};

#[test]
fn reserve_first() {
    for side in [FirstCeil, SecondFloor] {
        assert_eq!(lending_quote(side, None, || panic!()), Err(MissingReserve));
        assert_eq!(lending_quote(side, Some([1; 2]), || None), Ok(0));
    }
}

#[test]
fn asymmetric_slots_and_rounding() {
    let indices = Some([1, 200_000_000_000_001]);
    let amounts = || Some([2, 3]);
    assert_eq!(lending_quote(FirstCeil, indices, amounts), Ok(1));
    assert_eq!(lending_quote(SecondFloor, indices, amounts), Ok(6));
    for side in [FirstCeil, SecondFloor] {
        let quote = |index| lending_quote(side, Some([index; 2]), || Some([u64::MAX; 2]));
        assert_eq!(quote(100_000_000_000_000), Ok(u64::MAX));
        assert_eq!(quote(100_000_000_000_001), Err(Overflow));
    }
}
