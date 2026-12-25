unsafe extern "C" { fn _rjem_malloc(size: usize) -> *mut u8; fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8; fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32); }
struct ShimAlloc; unsafe impl std::alloc::GlobalAlloc for ShimAlloc {
 #[inline] unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 { unsafe { if l.align() <= 16 && l.align() <= l.size() { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32) } } }
 #[inline] unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) { unsafe { _rjem_sdallocx(p, l.size(), 0) } } }
#[global_allocator] static SHIM_ALLOC: ShimAlloc = ShimAlloc;
fn main() {
    use l1::{table::Meta, users};
    std::hint::black_box((Meta::insert_table as fn(_, _) -> _, users::first as fn(_) -> _, users::eat as fn(_), users::tier as fn(_, _, _)));
}
