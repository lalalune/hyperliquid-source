use node115_nonce_ring::{ArrayPrefix::*, read_array_prefix};

#[test]
fn short_counts_drain_before_depth_check() {
    for (marker, width) in [(0xdc, 2), (0xdd, 4)] {
        for available in 0..width {
            let bytes = [marker, 1, 2, 3];
            let mut input = &bytes[..=available];
            let mut depth = 1;
            assert_eq!(read_array_prefix(&mut input, &mut depth), Some(Error(1)));
            assert!(input.is_empty());
            assert_eq!(depth, 1);
        }
    }
}

#[test]
fn depth_one_consumes_only_header_even_for_empty_array() {
    let mut input = &[0x90, 0x92][..];
    let mut depth = 1;
    assert_eq!(read_array_prefix(&mut input, &mut depth), Some(Error(8)));
    assert_eq!(depth, 0);
    assert_eq!(read_array_prefix(&mut input, &mut depth), Some(ZeroDepth));
    assert!(input.is_empty());
}

#[test]
fn array32_count_survives_reserve_clamp() {
    let mut input = &[0xdd, 0, 2, 0, 1, 42][..];
    let mut depth = 2;
    assert_eq!(
        read_array_prefix(&mut input, &mut depth),
        Some(Enter {
            count: 131_073,
            reserve_bytes: 1 << 20,
        })
    );
    assert_eq!(input, [42]);
    assert_eq!(depth, 1);
}
