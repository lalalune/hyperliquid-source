use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Waker;
#[repr(C)]
struct Shared {
    strong: *const AtomicUsize,
    metadata: usize,
}
#[cfg(not(test))]
extern "Rust" {
    fn last(owner: &mut Shared);
}
impl Drop for Shared {
    fn drop(&mut self) {
        if let Some(count) = unsafe { self.strong.as_ref() } {
            if count.fetch_sub(1, Ordering::Release) == 1 {
                std::sync::atomic::fence(Ordering::Acquire);
                unsafe { last(self) }
            }
        }
    }
}
#[repr(C)]
pub struct Trailer {
    links: [usize; 2],
    waker: Option<Waker>,
    shared: Shared,
}
#[no_mangle]
pub unsafe fn destroy(ptr: *mut Trailer) {
    std::ptr::drop_in_place(ptr);
}
#[repr(C)]
pub struct Meta {
    drop: usize,
    size: usize,
    align: usize,
}
#[cfg(not(test))]
extern "C" {
    fn release(base: *const AtomicUsize, size: usize, flags: u32);
}
#[inline(never)]
unsafe fn weak(base: *const AtomicUsize, m: &Meta) {
    finish(base, m, || m.align)
}
#[inline(always)]
unsafe fn finish(base: *const AtomicUsize, m: &Meta, alignment: impl FnOnce() -> usize) {
    if base.addr() == usize::MAX || (*base.add(1)).fetch_sub(1, Ordering::Release) != 1 {
        return;
    }
    std::sync::atomic::fence(Ordering::Acquire);
    let payload = m.size;
    let align = alignment();
    let a = align.max(8);
    let size = payload.wrapping_add(a).wrapping_add(15) & a.wrapping_neg();
    if size != 0 {
        let flags = if a > size || align as u32 > 16 {
            a.trailing_zeros()
        } else {
            0
        };
        release(base, size, flags);
    }
}
struct WeakGuard(*const AtomicUsize, &'static Meta);
impl Drop for WeakGuard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { weak(self.0, self.1) }
    }
}
#[no_mangle]
unsafe fn slow(s: &mut Shared) {
    let base = s.strong;
    let m = &*(s.metadata as *const Meta);
    let guard = WeakGuard(base, m);
    let align = m.align;
    if m.drop != 0 {
        let destroy: unsafe fn(*const u8) = std::mem::transmute(m.drop);
        destroy(base.cast::<u8>().wrapping_add(((align - 1) & !15) + 16));
    }
    std::mem::forget(guard);
    finish(base, m, || align)
}

#[cfg(test)]
use checks::{last, release};
#[cfg(test)]
mod checks {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::Mutex;
    static LOG: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());
    pub(super) unsafe fn last(owner: &mut Shared) {
        slow(owner)
    }
    pub(super) unsafe fn release(_: *const AtomicUsize, size: usize, flags: u32) {
        LOG.lock().unwrap().push((size, flags));
    }
    unsafe fn fail(_: *const u8) {
        panic!("synthetic payload")
    }
    #[test]
    fn paths() {
        for (strong, weak_count, panic, expected) in [
            (2, 1, false, 1),
            (1, 2, false, 1),
            (1, 1, false, 0),
            (1, 1, true, 0),
            (1, 2, true, 1),
        ] {
            let counts = [AtomicUsize::new(strong), AtomicUsize::new(weak_count)];
            let m = Box::leak(Box::new(Meta {
                drop: if panic { fail as *const () as usize } else { 0 },
                size: 32,
                align: 32,
            }));
            let owner = Shared {
                strong: counts.as_ptr(),
                metadata: m as *const Meta as usize,
            };
            assert_eq!(
                catch_unwind(AssertUnwindSafe(|| drop(owner))).is_err(),
                panic
            );
            assert_eq!(counts[0].load(Ordering::Relaxed), strong - 1);
            assert_eq!(counts[1].load(Ordering::Relaxed), expected);
            let events = std::mem::take(&mut *LOG.lock().unwrap());
            assert_eq!(events, if expected == 0 { vec![(64, 5)] } else { vec![] });
        }
        for (size, align, expected) in [
            (0, 1, (16, 0)),
            (1, 8, (24, 0)),
            (16, 16, (32, 0)),
            (64, 64, (128, 6)),
        ] {
            let counts = [AtomicUsize::new(0), AtomicUsize::new(1)];
            let m = Meta {
                drop: 0,
                size,
                align,
            };
            unsafe {
                weak(std::ptr::without_provenance(usize::MAX), &m);
                weak(counts.as_ptr(), &m);
            }
            assert_eq!(std::mem::take(&mut *LOG.lock().unwrap()), [expected]);
        }
    }
}
