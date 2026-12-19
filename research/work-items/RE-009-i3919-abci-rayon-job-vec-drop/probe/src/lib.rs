//! RE-009 probe (MIT): drop glue for the Option<Vec<T>> (T 24 bytes) that node 115 0x5640540 drops for two rayon
//! StackJob functions (0x5448770, 0x5448ea0). T stands in for the 24-byte element whose drop glue is 0x5b0c670
//! (registered as the ABCI batch producer input vector drop); its Drop stays out of line like that call.
//! The allocator forwards like tikv-jemallocator; the jemalloc symbols stay unresolved and nothing is executed.
pub struct T24(pub [u64; 3]);
impl Drop for T24 {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(self.0[0]) == 1 {
            panic!();
        }
    }
}
#[unsafe(no_mangle)]
pub static DROP: unsafe fn(*mut Option<Vec<T24>>) = core::ptr::drop_in_place::<Option<Vec<T24>>>;
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

