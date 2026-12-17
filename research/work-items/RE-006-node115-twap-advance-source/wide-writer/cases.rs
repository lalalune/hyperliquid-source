// Test-only providers. The measured object is built without cfg(test).
use super::*;
use std::alloc::{alloc, dealloc, Layout};
use std::sync::atomic::{AtomicUsize, Ordering};
static FREES: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
extern "C" fn allocate(n: usize) -> *mut u8 {
    unsafe { alloc(Layout::array::<u8>(n).unwrap()) }
}

#[no_mangle]
extern "C" fn release(p: *mut u8, n: usize, _: u32) {
    FREES.fetch_add(1, Ordering::Relaxed);
    unsafe { dealloc(p, Layout::array::<u8>(n).unwrap()) }
}

#[no_mangle]
fn resolve(out: &mut [Pad<u64>; 2], links: &Pad<u64>, _: u64) {
    let tag = unsafe { links.assume_init() };
    if tag < 2 {
        out[0].write(42);
    }
    out[1].write(tag);
}

#[test]
fn handoff() {
    let token = |a, b| Token([Pad::uninit(); 72], a, b, [Pad::uninit(); 270]);
    let mut c = Context {
        pairs: vec![
            Pair(0, 1, [Pad::uninit(); 2]),
            Pair(0, 1, [Pad::uninit(); 2]),
        ],
        tokens: vec![token(2, 0), token(9, 5)],
        gap: [Pad::uninit(); 3],
        links: Pad::new(2),
    };
    let mut input = Input {
        pair: 0,
        total: 120,
        duration: 59.9995,
        price: 500,
        flags: [3, 4, 5],
        millis: 86400999,
        filled: 20,
        value: 400000000,
        tail: [Pad::uninit(); 20],
        user: [8; 20],
    };
    for (pair, tag, name) in [
        (0, 2, "PURR/USDC"),
        (1, 3, "@1"),
        (1, 0, "#420"),
        (1, 1, "#421"),
    ] {
        input.pair = pair;
        c.links.write(tag);
        let d = describe(&input, &c);
        assert_eq!(
            unsafe { std::slice::from_raw_parts(d.name.1, d.name.2) },
            name.as_bytes()
        );
        assert_eq!(
            (d.price, d.total, d.filled, d.value, d.minutes),
            (Some(0.5), 1.2, 0.2, 4., 1)
        );
        assert_eq!(
            (d.flags, d.user, d.millis, d.marker),
            ([5, 3, 4], [8; 20], 86400999, 2)
        );
    }
    c.tokens[1].2 = 1;
    assert!(std::panic::catch_unwind(|| describe(&input, &c)).is_err());
    c.tokens.clear();
    assert!(std::panic::catch_unwind(|| describe(&input, &c)).is_err());
    input.total = 0;
    input.filled = 0;
    input.price = 0;
    input.duration = f64::INFINITY;
    let d = describe(&input, &c);
    assert_eq!((d.price, d.minutes), (None, 0));
    drop(d);
    input.pair = 2;
    assert!(std::panic::catch_unwind(|| describe(&input, &c)).is_err());
    assert_eq!(FREES.load(Ordering::Relaxed), 7);
}
