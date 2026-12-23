use crate::reserved::*;

fn at(tag: u8, n: u64) -> Address {
    let mut a = [0; 20];
    a[0] = tag;
    a[12..].copy_from_slice(&n.to_be_bytes());
    Address(a)
}
#[test]
fn range_bounds() {
    for (tag, count) in [(0x30, 1_000_000), (0x31, 1_000_000), (0x32, 99_999)] {
        assert!(is_reserved(&at(tag, 0)) && is_reserved(&at(tag, count - 1)) && !is_reserved(&at(tag, count)));
    }
    assert!(!is_reserved(&at(0x2f, 0)) && !is_reserved(&at(0x33, 0)) && !is_reserved(&at(0x20, 5)));
    let mut gap = at(0x30, 7);
    gap.0[5] = 1;
    assert!(!is_reserved(&gap));
}
#[test]
fn future_layout() {
    assert_eq!(size_of_val(&crate::serve::accept(crate::serve::Stream::new(), 1)), 0x2e90);
}
