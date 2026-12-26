// SPDX-License-Identifier: MIT
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}

// Static layout model. No record or timer is constructed or executed.
use std::mem::{offset_of, size_of, MaybeUninit};
use std::sync::Arc;

#[allow(dead_code)]
enum Handle {
    First(Arc<scheduler::First>),
    Second(Arc<scheduler::Second>),
}

extern "Rust" {
    fn release_timer(x: &mut Timer);
}

#[allow(dead_code)]
struct Timer([u64; 12]);
impl Drop for Timer {
    #[inline(never)]
    fn drop(&mut self) {
        // The timer body belongs to an external, separately registered function.
        unsafe { release_timer(self) }
    }
}

#[repr(C)]
struct Delay(Handle, Timer);

struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        *self.0 = 0;
    }
}

struct Cleanup<'a>(&'a mut MaybeUninit<Delay>);
impl Drop for Cleanup<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        // This guard exists only for a suspended delay with an initialized handle.
        unsafe { self.0.assume_init_drop() }
    }
}

type Owner = MaybeUninit<Box<dyn std::any::Any>>;

// Opaque spaces specify only the observed offsets. Inactive slots may be empty.
// The state bytes must select the initialized owners for this record.
#[repr(C)]
pub struct Record {
    head: [u8; 24],
    initial: Owner,
    before_delay: [u8; 24],
    delay: MaybeUninit<Delay>,
    active: Owner,
    before_inner: [u8; 32],
    inner: Owner,
    before_flag: [u8; 33],
    flag: u8,
    stage: u8,
    before_phase: [u8; 5],
    phase: u8,
    before_outer: [u8; 7],
    outer: u8,
}

const _: () = {
    assert!(size_of::<Delay>() == 112 && offset_of!(Delay, 1) == 16);
    assert!(offset_of!(Record, initial) == 24 && offset_of!(Record, delay) == 64);
    assert!(offset_of!(Record, active) == 176 && offset_of!(Record, inner) == 224);
    assert!(offset_of!(Record, flag) == 273 && offset_of!(Record, stage) == 274);
    assert!(offset_of!(Record, phase) == 280 && offset_of!(Record, outer) == 288);
};

impl Drop for Record {
    fn drop(&mut self) {
        if self.outer != 3 {
            return;
        }
        // Only one of the three owners is live. Delay is live only in the last arm.
        match self.phase {
            0 => unsafe { self.initial.assume_init_drop() },
            3 => match self.stage {
                0 => unsafe { self.inner.assume_init_drop() },
                3 => {
                    let _clear = Clear(&mut self.flag);
                    let _delay = Cleanup(&mut self.delay);
                    unsafe { self.active.assume_init_drop() }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

#[no_mangle]
pub fn cleanup() -> unsafe fn(*mut Record) {
    std::ptr::drop_in_place::<Record>
}
