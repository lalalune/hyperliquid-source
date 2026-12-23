use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }

    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;
use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "Rust" {
    fn ext_drop(p: *mut u8);
    fn arc_drop_slow_a(this: *mut *mut AtomicUsize);
    fn arc_drop_slow_b(this: *mut *mut AtomicUsize);
    fn readiness_drop(p: *mut u8);
}

struct Handle(*mut u8);
impl Drop for Handle {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let h = *(self.0.add(0xf0) as *mut *mut *const unsafe fn(*mut u8));
            (**h)(h as *mut u8);
        }
    }
}
struct WakerSlot(*mut u8);
impl Drop for WakerSlot {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let vt = *(self.0.add(0x178) as *const *const [unsafe fn(*const ()); 4]);
            if !vt.is_null() {
                ((*vt)[3])(*(self.0.add(0x180) as *const *const ()));
            }
        }
    }
}

unsafe fn arc_a(this: *mut *mut AtomicUsize) {
    if (**this).fetch_sub(1, Ordering::Release) != 1 { return; }
    fence(Ordering::Acquire);
    arc_drop_slow_a(this);
}
unsafe fn arc_b(this: *mut *mut AtomicUsize) {
    let inner = &*(*(this as *const usize) as *const AtomicUsize);
    if inner.fetch_sub(1, Ordering::AcqRel) == 1 {
        arc_drop_slow_b(this);
    }
}
unsafe fn drop_arc_enum(e: *mut u8) {
    let this = e.add(8) as *mut *mut AtomicUsize;
    match *e { 0 => arc_a(this), _ => arc_b(this) }
}

#[inline(always)]
unsafe fn drop_readiness(p: *mut u8) {
    let _w = WakerSlot(p);
    readiness_drop(p.add(0x160));
}
macro_rules! coroutine_drop {
    ($m:ident, $name:ident, $inner:ident, $k:expr) => {
        mod $m {
            use super::*;

            #[inline(never)]
            fn $inner(p: *mut u8) { black_box($k); unsafe { ext_drop(p) } }

            struct Field(*mut u8);
            impl Drop for Field {
                #[inline(always)]
                fn drop(&mut self) { $inner(unsafe { self.0.add(0x120) }) }
            }

            unsafe fn state4(p: *mut u8) {
                let _h = Handle(p);
                inner4(p);
            }
            unsafe fn inner4(p: *mut u8) {
                if *p.add(0x188) == 3 && *p.add(0x180) == 3 {
                    let _f = Field(p);
                    drop_arc_enum(p.add(0x110));
                }
            }

            #[inline(never)]
            #[no_mangle]
            pub unsafe fn $name(p: *mut u8) {
                match *p.add(0xe8) {
                    3 => {
                        if *p.add(0x1b8) == 3 && *p.add(0x1b0) == 3 && *p.add(0x138) == 3 && *p.add(0x1a8) == 3 && *p.add(0x1a0) == 3 {
                            drop_readiness(p);
                        }
                    }
                    4 => state4(p),
                    _ => {}
                }
            }
        }
    };
}

coroutine_drop!(c2a93410, drop_2a93410, drop_2abc7e0, 1usize);
coroutine_drop!(c5a3a360, drop_5a3a360, drop_5a52490, 2usize);

fn main() {
    black_box((c2a93410::drop_2a93410 as *const (), c5a3a360::drop_5a3a360 as *const ()));
}
