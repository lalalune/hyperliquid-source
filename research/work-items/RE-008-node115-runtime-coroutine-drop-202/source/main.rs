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

extern "Rust" {
    fn ext_drop(p: *mut u8);
}

macro_rules! coroutine_drop {
    ($name:ident, $a:ident, $b:ident, $c:ident, $ka:expr, $kb:expr, $kc:expr) => {
        #[inline(never)]
        fn $a(p: *mut u8) { black_box($ka); unsafe { ext_drop(p) } }
        #[inline(never)]
        fn $b(p: *mut u8) { black_box($kb); unsafe { ext_drop(p) } }
        #[inline(never)]
        fn $c(p: *mut u8) { black_box($kc); unsafe { ext_drop(p) } }

        #[inline(never)]
        #[no_mangle]
        pub unsafe fn $name(p: *mut u8) {
            // live in suspend state 3: upvar copy at +0x178, String at +0x2d0
            // (drop flag +0x6fa), futures at +0x300 and +0x3c8
            struct Upvar(*mut u8);
            impl Drop for Upvar { #[inline(always)] fn drop(&mut self) { $c(unsafe { self.0.add(0x178) }) } }
            struct Text(*mut u8);
            impl Drop for Text {
                #[inline(always)]
                fn drop(&mut self) {
                    unsafe {
                        *self.0.add(0x6fa) = 0;
                        std::ptr::drop_in_place(self.0.add(0x2d0) as *mut String);
                    }
                }
            }
            struct Inner(*mut u8);
            impl Drop for Inner { #[inline(always)] fn drop(&mut self) { $b(unsafe { self.0.add(0x300) }) } }
            match *p.add(0x6f9) {
                0 => $c(p.add(0x10)),
                3 => {
                    let _upvar = Upvar(p);
                    let _text = Text(p);
                    let _inner = Inner(p);
                    $a(p.add(0x3c8));
                }
                _ => {}
            }
        }
    };
}

coroutine_drop!(drop_2ac25f0, drop_2ac7100, drop_2a9f960, drop_2ab23d0, 1usize, 2usize, 3usize);
coroutine_drop!(drop_2ca6190, drop_2caa0b0, drop_2c9a1d0, drop_2c97a00, 4usize, 5usize, 6usize);

fn main() {
    black_box((drop_2ac25f0 as *const (), drop_2ca6190 as *const ()));
}
