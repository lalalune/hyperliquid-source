#![no_main]
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Child {
    bytes: std::mem::ManuallyDrop<Vec<u8>>,
    opaque: [u64; 19],
}
extern "Rust" {
    fn child_release(p: &mut Child);
}
#[inline(never)]
fn dispose(p: &mut Child) {
    unsafe { child_release(p) }
}
impl Drop for Child {
    #[inline(always)]
    fn drop(&mut self) {
        dispose(self)
    }
}
#[repr(C)]
pub struct Aux {
    prefix: [u64; 5],
    bytes: Vec<u8>,
    a: Vec<u64>,
    meta: u64,
    b: Vec<u64>,
    rest: [u64; 4],
    left: Option<Child>,
    right: Option<Child>,
}
#[no_mangle]
pub unsafe fn release(p: *mut Aux) {
    std::ptr::drop_in_place(p)
}
