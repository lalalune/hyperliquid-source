use node115_ring_span::key_addresses;

const EMPTY: [u64; 4] = [0, 8, 0, 0];
const TREE: [u64; 4] = [1 << 63, 16, 3, 1];

#[test]
fn wrap_then_second_then_extensions_including_duplicates() {
    let got = key_addresses(
        [[4, 1000, 3, 3], [1, 2000, 0, 1]],
        &[EMPTY, TREE, [2, 3000, 1, 2]],
        |d| {
            assert_eq!(d, [1, 0, 16, 3, 1, 0, 16, 3, 1]);
            [2000]
        },
    );
    assert_eq!(got, Ok(vec![1144, 1000, 1048, 2000, 2000, 3048, 3000]));
}

#[test]
fn limits_are_per_header_and_outer_length() {
    let full = [10_000, 4096, 0, 10_000];
    let mut extra = vec![EMPTY; 10_000];
    extra[9999] = full;
    let got = key_addresses([full; 2], &extra, |_| []).unwrap();
    assert_eq!(got.len(), 30_000);
    assert_eq!(got[29_999], 4096 + 9999 * 48);
    extra.push(EMPTY);
    assert_eq!(key_addresses([EMPTY; 2], &extra, |_| []), Err(0x158));
    assert_eq!(key_addresses([EMPTY; 2], &[], |_| []), Ok(vec![]));
}

#[test]
fn unsigned_rejections_preserve_collection_order() {
    for n in [10_001, 1 << 63, u64::MAX] {
        let bad = [1 << 63, 0, 0, n];
        for (pair, extra, expected) in [
            ([bad, TREE], &[][..], 0),
            ([TREE, bad], &[][..], 0),
            ([TREE; 2], &[bad][..], 2),
            ([TREE; 2], &[TREE, bad, TREE][..], 3),
        ] {
            let mut visits = 0;
            let result = key_addresses(pair, extra, |_| {
                visits += 1;
                [512]
            });
            assert_eq!((result, visits), (Err(0x158), expected));
        }
    }
}
