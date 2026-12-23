// MIT. Reuse the existing #115 prefix and Display implementations.
#[path = "../../../src/node115-risk-mark-clear/src/lib.rs"]
mod layout;
use layout::{OracleKind, Owner};

// Object-only jemalloc ABI. Tests use the normal Rust allocator.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            mallocx(l.size(), flags(l))
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sdallocx(p, l.size(), flags(l))
        }
    }
    #[global_allocator]
    static HEAP: Jemalloc = Jemalloc;
}

#[no_mangle]
pub fn clear(owner: &mut Owner) {
    let origin = owner.source;
    for row in std::mem::take(&mut owner.mark) {
        let kind = OracleKind::Mark;
        let source = origin;
        let key = row.asset;
        let display = if key <= 9_999 {
            key as u32
        } else if key > 99_899_999 {
            u32::MAX
        } else {
            std::hint::cold_path();
            (key + 100_000) as u32
        };
        owner.messages.push(format!(
            "Missing price, keeping old {} price asset={} oracle_kind={}",
            source, display, kind
        ));
    }
}

#[test]
fn clear_twice() {
    use layout::{Price, Source};
    let price = |asset| Price {
        asset,
        multiplier: i64::MIN,
    };
    let mut o = Owner {
        source: Source::Reference,
        spot: vec![price(5)],
        external: vec![price(6)],
        mark: [9999, 10000, 99899999, 99900000, 1 << 32, u64::MAX]
            .map(price)
            .to_vec(),
        messages: vec!["first".into()],
    };
    clear(&mut o);
    clear(&mut o);
    assert_eq!(o.mark.capacity(), 0);
    assert_eq!(o.spot, [price(5)]);
    assert_eq!(o.external, [price(6)]);
    assert_eq!(o.messages.len(), 7);
    assert_eq!(o.messages[0], "first");
    for (msg, id) in
        o.messages[1..]
            .iter()
            .zip([9999, 110000, 99999999, u32::MAX, u32::MAX, u32::MAX])
    {
        assert_eq!(
            msg,
            &format!("Missing price, keeping old reference price asset={id} oracle_kind=Mark")
        );
    }
}
