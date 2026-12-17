use evm::precompiles::*;
use std::collections::BTreeMap;

#[test]
fn spot_fallback_includes_zero_last_and_ignores_zero_sides() {
    for (first_levels, last_price, expected) in [
        ([0, 0], 77, 77),
        ([-10001, 0], 0, 5000),
        ([0, 10001], 10000, 10000),
        ([-10, 30], 4, 10),
        ([-10, 30], 40, 30),
        ([-10, 30], 25, 25),
        ([0, i64::MIN], u64::MAX, 0xbfff_ffff_ffff_ffff),
    ] {
        assert_eq!(
            SpotBook {
                first_levels,
                last_price
            }
            .fallback_price(),
            expected
        );
    }
}

#[test]
fn encoded_spot_selects_book_after_reverse_lookup() {
    let state = SpotReadState {
        spot_tokens: &[1, 0],
        token_spots: &[vec![1], vec![0]],
        pairs: &BTreeMap::from([(3, [0, 1])]),
        token_pairs: &BTreeMap::from([(0, 3), (1, 3)]),
    };
    let books = [
        SpotBook {
            first_levels: [0, 0],
            last_price: 42,
        },
        SpotBook {
            first_levels: [-31, 81],
            last_price: 10,
        },
    ];
    let mut data = [0; 32];
    data[28..].copy_from_slice(&100000030u32.to_be_bytes());
    let mut bytes = vec![0; 32];
    bytes[31] = 31;
    assert_eq!(
        execute_spot_read_precompile(&data, 3112, &state, |i| books[i].fallback_price()),
        ReadPrecompileOutput::Ok {
            gas_used: 3112,
            bytes
        }
    );
}

#[test]
fn snapshot_rejects_missing_and_overflowing_book_records() {
    let mut image = [0u8; 24 + 0x120];
    image[8..16].copy_from_slice(&24u64.to_le_bytes());
    image[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        SpotBook::from_snapshot(&image, 0, 0, 0)
            .unwrap()
            .fallback_price(),
        0
    );
    assert_eq!(
        SpotBook::from_snapshot(&image[..image.len() - 1], 0, 0, 0),
        None
    );
    assert_eq!(SpotBook::from_snapshot(&image, 0, 0, usize::MAX - 1), None);
    assert_eq!(SpotBook::from_snapshot(&image, 1, 0, 0), None);
    image[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(SpotBook::from_snapshot(&image, 0, 0, 0), None);
}
