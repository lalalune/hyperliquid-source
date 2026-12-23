#![no_std]
use core::sync::atomic::{AtomicUsize, Ordering::*};
#[repr(C)]
pub struct Header {
    state: AtomicUsize,
    next: usize,
    table: &'static Table,
}
#[repr(C)]
struct Table {
    other: [usize; 4],
    slow: unsafe fn(*mut Header),
}
#[no_mangle]
pub unsafe fn detach(h: *mut Header) {
    if (*h)
        .state
        .compare_exchange(204, 132, AcqRel, Acquire)
        .is_err()
    {
        ((*h).table.slow)(h)
    }
}
#[no_mangle]
pub unsafe fn fallback(h: *mut Header) {
    slow(h)
}
#[inline(never)]
unsafe fn slow(h: *mut Header) {
    let state = &(*h).state;
    let mut old = state.load(Acquire);
    loop {
        assert!(old & 8 != 0);
        let new = if old & 2 != 0 { old & !8 } else { old & !26 };
        match state.compare_exchange_weak(old, new, AcqRel, Acquire) {
            Ok(_) => {
                after(h, old & 2 != 0, new & 16 == 0);
                return;
            }
            Err(actual) => old = actual,
        }
    }
}
// Explicit boundary before stage destruction, waker disposal and release.
#[cfg(not(test))]
extern "Rust" {
    fn after(h: *mut Header, complete: bool, clear: bool);
}
#[cfg(test)]
unsafe fn after(h: *mut Header, complete: bool, clear: bool) {
    (*h).next = 4 + 2 * usize::from(complete) + usize::from(clear);
}
#[cfg(test)]
mod tests {
    use super::*;
    static TABLE: Table = Table {
        other: [0; 4],
        slow: fallback,
    };
    #[test]
    fn detach_matrix() {
        for count in [0, 1, 2, 3, usize::MAX >> 6] {
            for flags in 0..64 {
                if flags & 8 == 0 {
                    continue;
                }
                let old = count * 64 + flags;
                let mut h = Header {
                    state: AtomicUsize::new(old),
                    next: 0,
                    table: &TABLE,
                };
                unsafe { detach(&mut h) }
                let (expected, events) = if old == 204 {
                    (132, 0)
                } else {
                    match flags & 18 {
                        0 => (old - 8, 5),
                        16 => (old - 24, 5),
                        2 => (old - 8, 7),
                        18 => (old - 8, 6),
                        _ => unreachable!(),
                    }
                };
                assert_eq!((*h.state.get_mut(), h.next), (expected, events));
            }
        }
    }
    #[test]
    #[should_panic]
    fn missing_interest() {
        let mut h = Header {
            state: AtomicUsize::new(132),
            next: 0,
            table: &TABLE,
        };
        unsafe { detach(&mut h) }
    }
}
