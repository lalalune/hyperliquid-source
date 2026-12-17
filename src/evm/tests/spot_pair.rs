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

#[test]
fn pair_routing_and_rejected_conversion() {
    let mut books = [
        SpotBook {
            first_levels: [-10, 90],
            last_price: 50,
        },
        SpotBook {
            first_levels: [-99_999_970, 99_999_980],
            last_price: 99_999_975,
        },
    ];
    let mut state = SpotReadState {
        spot_tokens: &[2, 1],
        token_spots: &[vec![], vec![1], vec![0]],
        pairs: &[(3, [2, 1])].into(),
        token_pairs: &[(1, 3), (2, 3)].into(),
    };
    let empty = Default::default();
    // 20,20,25,30,30,50
    assert_eq!(state.spot_price(0, &books, &empty), Some(27));
    assert_eq!(state.spot_price(0, &books, &[2].into()), Some(50));
    assert_eq!(state.spot_price(0, &[], &empty), None);
    for price in [100_000_000, 100_000_001, u64::MAX] {
        books[1].last_price = price;
        assert_eq!(state.spot_price(0, &books, &empty), Some(50));
    }
    books[1].last_price = 99_999_975;
    books[1].first_levels[0] = i64::MIN;
    assert_eq!(state.spot_price(0, &books, &empty), Some(50));
    books[1].first_levels[0] = -99_999_970;
    let original = state.token_spots;
    let ambiguous = [vec![], vec![1, 0], vec![0]];
    state.token_spots = &ambiguous;
    assert_eq!(state.spot_price(0, &books, &empty), Some(50));
    state.token_spots = original;
    let incomplete = [(2, 3)].into();
    state.token_pairs = &incomplete;
    assert_eq!(state.spot_price(0, &books, &empty), Some(50));
}
