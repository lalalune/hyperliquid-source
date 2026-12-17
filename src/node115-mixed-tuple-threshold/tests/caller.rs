#[path = "../caller.rs"]
mod caller;
use caller::{write_checked_prefix, CallerCheck};

#[test]
fn checked_prefix_at_caller_edges() {
    use CallerCheck::*;
    let mut out = [0x55, 0xaa, 0xcc];
    let low = 10_000_000_000;
    let high = 500_000_000_000_000;
    for check in [
        Product(low - 1),
        Product(high + 1),
        ReturnedLimit {
            value: 1 << 63,
            limit: 1,
        },
    ] {
        assert_eq!(
            write_checked_prefix(check, [0; 3], [0; 3], 0, 0, 0, &mut out),
            None
        );
        assert_eq!(out, [0x55, 0xaa, 0xcc]);
    }
    for check in [
        Product(low),
        Product(high),
        ReturnedLimit {
            value: u64::MAX,
            limit: u64::MAX,
        },
    ] {
        assert_eq!(
            write_checked_prefix(check, [0; 3], [1; 3], 5000, 0, 0, &mut out),
            Some(3)
        );
        assert_eq!(out, [0x78, 0, 1]);
        assert_eq!(
            write_checked_prefix(check, [0; 3], [0; 3], 0, 0, 0, &mut out),
            Some(2)
        );
        assert_eq!(out, [0xa2, 1, 1]);
    }
}
