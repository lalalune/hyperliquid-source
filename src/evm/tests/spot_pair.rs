use evm::precompiles::*;

#[test]
fn complement_checks_metadata_before_price() {
    let pairs = [(8, [1, 2]), (9, [3, 3]), (10, [5, 1])].into();
    let reverse = [(1, 8), (2, 8), (3, 9), (4, 7), (5, 10)].into();
    let state = SpotReadState {
        spot_tokens: &[0, 1, 2, 3, 4, 5],
        token_spots: &[vec![], vec![1000], vec![2, 3], vec![]],
        pairs: &pairs,
        token_pairs: &reverse,
    };
    for (index, tag) in [(0, 3), (1, 0), (3, 1), (4, 4)] {
        assert_eq!(state.complement_price(index, u64::MAX), Some(Err(tag)));
    }
    assert_eq!(state.complement_price(2, 0), Some(Ok((1000, 100_000_000))));
    assert_eq!(state.complement_price(2, 99_999_999), Some(Ok((1000, 1))));
    assert_eq!(state.complement_price(2, 100_000_000), Some(Err(9)));
    assert_eq!(state.complement_price(2, 100_000_001), Some(Err(8)));
    assert_eq!(state.complement_price(6, 1), None);
}
