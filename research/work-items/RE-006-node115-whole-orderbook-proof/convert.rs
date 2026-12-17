// Static codegen fixture only. The target allocator symbols remain external.
use std::alloc::{GlobalAlloc, Layout};
struct Heap;
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() > 16 {
            return std::ptr::null_mut();
        }
        _rjem_malloc(l.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), 0)
    }
}
#[global_allocator]
static HEAP: Heap = Heap;

#[repr(C)]
pub struct Request {
    cloid: [u8; 16],
    asset: u32,
}
pub enum Id {
    Numeric(u64),
    Client([u8; 16]),
}
#[repr(C)]
pub struct Cancel {
    asset: u32,
    id: Id,
}
#[no_mangle]
#[inline(never)]
pub fn convert(it: std::vec::IntoIter<Request>) -> Vec<Cancel> {
    it.map(|r| Cancel {
        asset: r.asset,
        id: Id::Client(r.cloid),
    })
    .collect()
}
fn main() {
    std::hint::black_box(convert as fn(_) -> _);
}
