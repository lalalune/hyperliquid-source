#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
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
unsafe fn destroy<I>(p: *mut I) {
    std::ptr::drop_in_place(p)
}
fn handle<I: Iterator<Item = Item>>(_: I) -> unsafe fn(*mut I) {
    destroy::<I>
}
#[no_mangle]
pub fn second<'a>(
    rows: Vec<Descriptor<'a>>,
    meta: &'a Vec<[u64; 4]>,
    owner: &'a Address,
    context: &'a u64,
) -> *const () {
    handle(stream(rows, meta, owner, context)) as *const ()
}
