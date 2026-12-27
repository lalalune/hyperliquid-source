#![no_main]
use std::mem::forget;
use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "Rust" {
    fn release_first(slot: *mut u8);
}
// This leaf has no local unwind edge at any of its call sites.
extern "C" {
    fn release_second(slot: *mut u8);
}
extern "Rust" {
    fn opaque(slot: *mut u8, id: u8);
}

#[inline(never)]
unsafe fn transfer(p: *mut u8) {
    opaque(p, 1);
}
#[inline(never)]
unsafe fn deliver(p: *mut u8) {
    opaque(p, 2);
}
#[inline(never)]
unsafe fn iterator(p: *mut u8) {
    opaque(p, 3);
}
#[inline(never)]
unsafe fn split(p: *mut u8) {
    opaque(p, 4);
}

#[inline(always)]
unsafe fn release<const FIRST: bool, const MAYBE: bool>(slot: *mut u8) {
    let counter = *slot.cast::<*mut AtomicUsize>();
    if MAYBE && counter.is_null() {
        return;
    }
    if (*counter).fetch_sub(1, Ordering::Release) == 1 {
        fence(Ordering::Acquire);
        if FIRST {
            release_first(slot)
        } else {
            release_second(slot)
        }
    }
}

struct Second<const MAYBE: bool, const BASE: usize>(*mut u8);
impl<const MAYBE: bool, const BASE: usize> Drop for Second<MAYBE, BASE> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            release::<false, MAYBE>(self.0.add(BASE + 8));
        }
    }
}
#[inline(always)]
unsafe fn pair<const MAYBE: bool, const BASE: usize>(p: *mut u8) {
    let _second = Second::<MAYBE, BASE>(p);
    release::<true, false>(p.add(BASE));
}
struct Flags(*mut u8);
impl Drop for Flags {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            *self.0.add(0x68) = 0;
            *self.0.add(0x69) = 0;
            *self.0.add(0x6a) = 0;
        }
    }
}
// Armed only while the nested operation can unwind.
struct Held(*mut u8);
impl Drop for Held {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if !(*self.0.add(0x10).cast::<*mut u8>()).is_null() && *self.0.add(0x69) == 1 {
                split(self.0.add(0x10));
            }
        }
    }
}
struct Clear(*mut u8);
impl Drop for Clear {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            *self.0.add(0x110) = 0;
        }
    }
}
struct Iter(*mut u8);
impl Drop for Iter {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            iterator(self.0);
        }
    }
}

#[inline(always)]
unsafe fn send<const AT: usize>(p: *mut u8) {
    match *p.add(AT + 0x228) {
        0 => pair::<false, AT>(p.add(0x10)),
        3 => deliver(p.add(AT + 0x88)),
        _ => (),
    }
}
#[inline(always)]
unsafe fn consume(p: *mut u8) {
    // Stage 4 must release the iterator even if send unwinds.
    let it = p.add(0x70);
    let stage = *p.add(0x111);
    match stage {
        3 => {
            let _flag = Clear(p);
            transfer(p.add(0x118));
            return;
        }
        4 => {
            let _flag = Clear(p);
            let iter = Iter(it);
            send::<0x110>(p); // On success stage 4 joins stage 5 below.
            forget(iter);
            forget(_flag);
        }
        5 => (),
        _ => return,
    }
    let _flag = Clear(p);
    iterator(it);
}
/// Compile-only witness for the work owned during peer processing.
///
/// # Safety
/// Requires the aligned #115 frame layout, initialized fields for the active
/// tags and live handles with the correct counts. Leaf names are inferred.
#[no_mangle]
pub unsafe fn cancel(p: *mut u8) {
    let state = *p.add(0x6b);
    match state {
        0 => pair::<true, 0x20>(p),
        3 | 4 => {
            let _flags = Flags(p);
            let held = Held(p);
            if state == 3 {
                consume(p);
            } else {
                send::<0x70>(p);
            }
            forget(held);
            if !(*p.add(0x10).cast::<*mut u8>()).is_null() && *p.add(0x69) != 0 {
                pair::<false, 0x10>(p);
            }
        }
        _ => (),
    }
}
