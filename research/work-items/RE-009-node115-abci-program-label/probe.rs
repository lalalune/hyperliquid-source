use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { _rjem_malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

mod convert {
    #[inline]
    pub fn get(p: &std::path::Path) -> String {
        p.file_name()
            .and_then(|s| s.to_str())
            .map_or_else(String::new, str::to_owned)
    }
}
#[inline(never)]
fn name() -> String {
    let Ok(p) = std::env::current_exe() else {
        return String::new();
    };
    convert::get(&p)
}
#[unsafe(no_mangle)]
pub fn expose() {
    std::hint::black_box(name as fn() -> String);
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
