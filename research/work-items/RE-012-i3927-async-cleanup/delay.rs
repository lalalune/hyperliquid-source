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
use std::mem::MaybeUninit;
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
        // The shared timer routine is an external binding.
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

macro_rules! scoped {
    ($name:ident,$external:ident) => {
        #[repr(C)]
        struct $name(u64);
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                extern "Rust" {
                    fn $external(x: &mut $name);
                }
                unsafe { $external(self) }
            }
        }
    };
}
scoped!(First, release_first);
#[repr(C)]
struct Common([u32; 41]);
impl Drop for Common {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn release_common(x: &mut Common);
        }
        unsafe { release_common(self) }
    }
}
scoped!(Item, release_item);
scoped!(Early, release_early);
scoped!(Late, release_late);

struct Guard<'a, T>(&'a mut MaybeUninit<T>);
impl<T> Drop for Guard<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { self.0.assume_init_drop() }
    }
}

#[repr(C)]
struct Second {
    head: [u8; 16],
    buf: MaybeUninit<String>,
    item: MaybeUninit<Item>,
    pad: [u8; 0x4d8 - 0x1b8],
    stage: u8,
}

#[repr(C)]
struct Third {
    head: [u8; 0x200 - 0x188],
    stage: u8,
    flag: u8,
    pad1: [u8; 6],
    early: MaybeUninit<Early>,
    pad2: [u8; 8],
    buf: MaybeUninit<Vec<u8>>,
    pad3: [u8; 16],
    late: MaybeUninit<Late>,
    pad: [u8; 0x401 - 0x248],
    outer: u8,
}

#[repr(C)]
struct Fourth {
    head: [u8; 24],
    delay: MaybeUninit<Delay>,
    stage: u8,
    pad: [u8; 7],
    outer: u8,
}

impl Drop for Second {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let x = self;
            if x.stage == 3 {
                let _buf = Guard(&mut x.buf);
                x.item.assume_init_drop();
            }
        }
    }
}
impl Drop for Third {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let x = self;
            if x.outer == 3 {
                match x.stage {
                    3 => x.early.assume_init_drop(),
                    5 => {
                        let _late = Clear(&mut x.flag);
                        let _buf = Guard(&mut x.buf);
                        x.late.assume_init_drop();
                    }
                    _ => {}
                }
            } else {
                std::hint::cold_path();
            }
        }
    }
}
impl Drop for Fourth {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let x = self;
            if x.outer == 3 && x.stage == 3 {
                x.delay.assume_init_drop();
            }
        }
    }
}

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
#[repr(C)]
struct Wait<T>(u64, T);
impl<T> Future for Wait<T> {
    type Output = ();
    // Force a suspension point. Polling behavior is outside this model.
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
extern "Rust" {
    // Layout witnesses only. Providers must initialize each active slot.
    fn first() -> First;
    fn second() -> Second;
    fn third() -> Third;
    fn fourth() -> Fourth;
    fn common() -> Common;
    fn head() -> [u64; 27];
    fn consume(head: &[u64; 27], b: bool);
    fn cond() -> bool;
}
async unsafe fn process() {
    let head = head();
    Wait(0, first()).await;
    {
        // Only these two suspension points own the common context.
        // Reverse-drop order: passive byte, common resource, active flag.
        let _active = Active(flag());
        let _context = common();
        let _passive = Passive(flag());
        Wait(0, second()).await;
        Wait(0, third()).await;
        if cond() {
            return;
        }
    }
    Wait(0, fourth()).await;
    consume(&head, true);
}
#[no_mangle]
pub fn witness() -> *const () {
    fn inner<F: Future>(_: unsafe fn() -> F) -> *const () {
        std::ptr::drop_in_place::<F> as *const ()
    }
    inner(process)
}
struct Active(u8);
extern "Rust" {
    fn flag() -> u8;
}
impl Drop for Active {
    #[inline(always)]
    fn drop(&mut self) {
        self.0 = 0;
    }
}

// The second byte is live across the same two awaits but never cleared.
#[allow(dead_code)]
struct Passive(u8);
impl Drop for Passive {
    fn drop(&mut self) {}
}
