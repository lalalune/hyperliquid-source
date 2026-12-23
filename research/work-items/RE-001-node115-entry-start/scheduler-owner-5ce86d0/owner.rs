use std::sync::atomic::{AtomicUsize, Ordering::*};
type Ptr = *mut u8;
#[cfg(not(test))]
extern "C" {
    fn release(p: Ptr, n: usize, flags: u32);
}
#[cfg(not(test))]
extern "C-unwind" {
    fn handle(p: Ptr);
    fn last(p: Ptr);
    fn drop_a(p: Ptr);
    fn drop_b(p: Ptr);
}

#[inline(never)]
unsafe fn first(p: Ptr) {
    drop_a(p)
}
#[inline(never)]
unsafe fn second(p: Ptr) {
    drop_b(p)
}

struct Weak(Ptr);
impl Drop for Weak {
    fn drop(&mut self) {
        unsafe {
            if self.0 as usize != usize::MAX
                && (*self.0.add(8).cast::<AtomicUsize>()).fetch_sub(1, Release) == 1
            {
                std::sync::atomic::fence(Acquire);
                release(self.0, 768, 7);
            }
        }
    }
}

struct Field<const KIND: u8>(Ptr);
impl<const KIND: u8> Drop for Field<KIND> {
    fn drop(&mut self) {
        unsafe {
            match KIND {
                0 => first(self.0.add(256)),
                1 => second(self.0.add(576)),
                _ => {
                    let field = self.0.add(568);
                    let ptr = *field.cast::<*const AtomicUsize>();
                    if (*ptr).fetch_sub(1, Release) == 1 {
                        std::sync::atomic::fence(Acquire);
                        handle(field)
                    }
                }
            }
        }
    }
}
#[repr(C)]
struct Hook(*const AtomicUsize, usize);
impl Drop for Hook {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() && (*self.0).fetch_sub(1, Release) == 1 {
                std::sync::atomic::fence(Acquire);
                last(std::ptr::from_mut(self).cast())
            }
        }
    }
}
#[repr(C)]
struct Pair(Hook, Hook);
struct Remaining(Ptr);
#[inline(never)]
unsafe fn cleanup(p: Ptr) {
    p.cast::<Pair>().drop_in_place()
}
impl Drop for Remaining {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { cleanup(self.0.add(512)) }
    }
}
/// # Safety
/// The slot must point to a live final-owner allocation with the observed
/// layout, valid counts, capacities and initialized drop fields.
#[no_mangle]
pub unsafe fn owner(slot: *const Ptr) {
    let p = *slot;
    let _weak = Weak(p);
    let n = *p.add(728).cast::<usize>();
    if n != 1 << 63 {
        // Model a valid byte allocation. Values above isize::MAX other than
        // the absent sentinel are outside the probe's input domain.
        std::hint::assert_unchecked(n <= isize::MAX as usize);
        if n != 0 {
            release(*p.add(736).cast::<Ptr>(), n, 0)
        }
    }
    let rows = *p.add(376).cast::<usize>();
    if rows != 0 {
        release(*p.add(368).cast::<Ptr>(), rows.wrapping_mul(24), 0)
    }
    let _pair = Remaining(p);
    {
        let _handle = Field::<2>(p);
        let _b = Field::<1>(p);
        let _a = Field::<0>(p);
    }
    std::mem::forget(_pair);
    p.add(512).cast::<Pair>().drop_in_place();
}

#[cfg(test)]
use cases::*;
#[cfg(test)]
mod cases {
    use super::*;
    use std::cell::RefCell;
    thread_local! {
    static LOG:RefCell<Vec<(usize,usize)>>=RefCell::new(vec![]);
    static FAIL:std::cell::Cell<usize>=std::cell::Cell::new(0);
    }
    fn visit(k: usize) {
        LOG.with_borrow_mut(|v| v.push((k, 0)));
        if FAIL.get() == k {
            panic!("field {k}")
        }
    }
    pub(super) unsafe fn drop_a(_: Ptr) {
        visit(1)
    }
    pub(super) unsafe fn drop_b(_: Ptr) {
        visit(2)
    }
    pub(super) unsafe fn handle(_: Ptr) {
        visit(3)
    }
    pub(super) unsafe fn last(p: Ptr) {
        visit((*p.cast::<Hook>()).1)
    }
    pub(super) unsafe fn release(_: Ptr, n: usize, f: u32) {
        LOG.with_borrow_mut(|v| v.push((n, f as usize)));
    }
    #[repr(align(128))]
    struct Storage([usize; 96]);
    #[test]
    fn order() {
        for fail in 0..=5 {
            for (n, rows, w) in [
                (0, 0, 1),
                (1 << 63, 2, 2),
                (17, 3, 1),
                (isize::MAX as usize, 0, 2),
            ] {
                let mut storage = Storage([0; 96]);
                let counts = [const { AtomicUsize::new(1) }; 3];
                let p = storage.0.as_mut_ptr().cast::<u8>();
                unsafe {
                    p.add(8).cast::<AtomicUsize>().write(AtomicUsize::new(w));
                    p.add(728).cast::<usize>().write(n);
                    p.add(376).cast::<usize>().write(rows);
                    p.add(568).cast::<*const AtomicUsize>().write(&counts[0]);
                    p.add(512)
                        .cast::<Pair>()
                        .write(Pair(Hook(&counts[1], 4), Hook(&counts[2], 5)));
                    FAIL.set(fail);
                    let result = std::panic::catch_unwind(|| owner(&p));
                    assert_eq!(result.is_err(), fail != 0);
                    assert_eq!((*p.add(8).cast::<AtomicUsize>()).load(Relaxed), w - 1);
                }
                assert!(counts.iter().all(|c| c.load(Relaxed) == 0));
                let mut expected = Vec::new();
                if n != 0 && n != 1 << 63 {
                    expected.push((n, 0))
                }
                if rows != 0 {
                    expected.push((rows * 24, 0))
                }
                expected.extend((1..=5).map(|i| (i, 0)));
                if w == 1 {
                    expected.push((768, 7))
                }
                assert_eq!(LOG.take(), expected);
            }
        }
    }
}
