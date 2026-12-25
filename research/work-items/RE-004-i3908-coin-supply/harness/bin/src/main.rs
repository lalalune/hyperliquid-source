unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct ShimAlloc;
unsafe impl std::alloc::GlobalAlloc for ShimAlloc {
    #[inline]
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        unsafe {
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), 0) }
    }
}
#[global_allocator]
static SHIM_ALLOC: ShimAlloc = ShimAlloc;
fn main() {
    use std::hint::black_box;
    black_box(l1::spot::put as fn(_, _));
    black_box(l1::spot_meta::SpotMeta::supply as fn(_, _, _, _) -> _);
    black_box(l1::spot::other_users as fn(_, _, _));
    black_box(l1::spot::walk as fn(_, _));
    black_box(l1::spot::grow as fn(_, _));
}
