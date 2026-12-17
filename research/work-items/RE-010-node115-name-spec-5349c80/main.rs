use std::hint::black_box;
// Minimal model of the tikv-jemallocator 0.6.0 GlobalAlloc logic (MIT), so the rebuild needs no
// registry crate; the extern functions are the jemalloc prefixed symbols.
mod je {
    use std::alloc::GlobalAlloc;
    use std::alloc::Layout;
    use std::ffi::c_int;
    use std::ffi::c_void;
    extern {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut c_void;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: c_int) -> *mut c_void;
        #[link_name = "_rjem_calloc"]
        fn calloc(n: usize, size: usize) -> *mut c_void;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
        #[link_name = "_rjem_realloc"]
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        #[link_name = "_rjem_rallocx"]
        fn rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    }
    const ALIGNOF_MAX_ALIGN_T: usize = 16;
    fn layout_to_flags(align: usize, size: usize) -> c_int {
        if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
            0
        } else {
            align.trailing_zeros() as c_int
        }
    }
    pub struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                malloc(layout.size())
            } else {
                mallocx(layout.size(), flags)
            };
            ptr as *mut u8
        }
        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                calloc(1, layout.size())
            } else {
                mallocx(layout.size(), flags | 0x40)
            };
            ptr as *mut u8
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr.is_null() || layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            sdallocx(ptr as *mut c_void, layout.size(), flags)
        }
        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if layout.size() == 0 || new_size == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), new_size);
            let ptr = if flags == 0 {
                realloc(ptr as *mut c_void, new_size)
            } else {
                rallocx(ptr as *mut c_void, new_size, flags)
            };
            ptr as *mut u8
        }
    }
}
#[global_allocator]
static GLOBAL: je::Jemalloc = je::Jemalloc;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    TooLong(*const String) = 0x158,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
pub struct Exchange(pub [u64; 64]);
pub struct Args { pub name: String, pub x: u64, pub flag: bool }
pub struct Spec { pub name: String, pub x: u64, pub flag: bool }
#[inline(never)]
fn put_spec(ex: &mut Exchange, mut user: User, spec: Spec) -> Result<(), ActionError> {
    user.0[0] = 1;
    black_box((ex, &mut user, spec));
    black_box(Ok(()))
}
#[inline(never)]
pub fn name_spec_handler(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform(a, user, ex)
}
#[inline(always)]
fn perform(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let s = a.name.as_str();
    let mut out = String::with_capacity(a.name.len());
    out.push_str(s);
    put_spec(ex, user, Spec { name: out, x: a.x, flag: a.flag })?;
    Ok(Success::Unit)
}

fn main() {
    let mut ex: Box<Exchange> = Box::new(Exchange([0; 64]));
    let f: fn(&Args, User, &mut Exchange) -> ActionResultWrap = black_box(name_spec_handler);
    let _ = black_box(f(&Args { name: black_box(String::new()), x: 1, flag: true }, User([0; 20]), &mut ex));
}
