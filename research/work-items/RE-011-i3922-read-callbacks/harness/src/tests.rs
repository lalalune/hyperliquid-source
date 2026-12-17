use super::*;
use std::mem::{offset_of, size_of};

fn header(fee: Option<u64>, used: u64) -> Header {
    Header {
        fee,
        opaque: [0; 67],
        limit: 200,
        used,
    }
}
fn fixture(writer: Option<u64>) -> Lock {
    let chain = Chain {
        prefix: [0; 1851],
        height: u64::MAX,
        padding: [0; 44],
        normal: header(Some(160_000_000), 200),
        middle: [0; 47],
        big: header(Some(240_000_000), 0),
    };
    Lock {
        prefix: [0; 5],
        tracking: writer.map(|n| Tracking {
            samples: [0; 30],
            writer: AtomicU64::new(n),
            origin: Instant::now(),
        }),
        rest: [0; 174],
        sample: true,
        enabled: writer.is_some(),
        inner: RwLock::new(State {
            opaque: [0; 138],
            chain: Box::new(chain),
            tail: [0; 3],
        }),
    }
}
#[test]
fn layout() {
    assert_eq!(offset_of!(Lock, inner), 0x6a8);
    assert_eq!(offset_of!(Lock, enabled), 0xb20);
    assert_eq!(offset_of!(Lock, sample), 0x6a0);
    assert_eq!(
        offset_of!(Lock, tracking) + offset_of!(Tracking, writer),
        0x118
    );
    assert_eq!(
        offset_of!(Lock, tracking) + offset_of!(Tracking, origin),
        0x120
    );
    assert_eq!(size_of::<Option<Tracking>>(), size_of::<Tracking>());
    assert_eq!(offset_of!(State, chain), 0x450);
    assert_eq!(offset_of!(Chain, height), 0x39d8);
    assert_eq!(offset_of!(Chain, normal), 0x3b40);
    assert_eq!(offset_of!(Chain, big), 0x3ef0);
    assert_eq!(offset_of!(Header, limit), 0x228);
    assert_eq!(offset_of!(Header, used), 0x230);
}
#[test]
fn read_both_headers_and_unlock() {
    for writer in [None, Some(0), Some(1), Some(u64::MAX)] {
        let l = fixture(writer);
        assert_eq!(height(&l, &[0; 3]), u64::MAX);
        assert_eq!(gas_price(&l, &[0; 3]), 180_000_000);
        assert_eq!(big_block_price(&l, &[0; 3]), 210_000_000);
        let (_, delay) = inspect(l.inner.read(), &l, |_| ());
        assert_eq!(delay.is_some(), writer.is_some_and(|n| n != 0));
        if writer == Some(u64::MAX) {
            assert_eq!(delay, Some(0.0))
        }
        assert!(l.inner.try_write().is_some());
    }
}
#[test]
fn floor() {
    for fee in [
        None,
        Some(0),
        Some(99_999_999),
        Some(100_000_000),
        Some(100_000_001),
    ] {
        assert_eq!(
            header(fee, 100).next(),
            fee.unwrap_or_default().max(100_000_000)
        );
    }
}
#[test]
fn unwind_releases_guard() {
    for writer in [None, Some(1)] {
        let l = fixture(writer);
        l.inner.write().chain.normal.fee = Some(u64::MAX);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| gas_price(&l, &[0; 3])));
        assert!(r.is_err());
        assert!(l.inner.try_write().is_some());
    }
}
