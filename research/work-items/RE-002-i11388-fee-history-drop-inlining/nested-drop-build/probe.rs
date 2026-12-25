// MIT. Compile-only drop probe. No allocations are served.
#![crate_type = "lib"]
use std::alloc::{GlobalAlloc, Layout};
struct Heap;
extern "C" {
    fn _rjem_sdallocx(p: *mut u8, n: usize, f: u32);
}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = l;
        std::ptr::null_mut()
    }
    #[inline(always)]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let a = l.align();
        _rjem_sdallocx(
            p,
            l.size(),
            if a <= 16 && a <= l.size() {
                0
            } else {
                a.trailing_zeros()
            },
        )
    }
}
#[global_allocator]
static HEAP: Heap = Heap;
#[repr(C)]
pub struct Ops([usize; 4], fn(&mut u64, u64, u64));
#[repr(C)]
pub struct Handle(Option<&'static Ops>, u64, u64, u64);
impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(ops) = self.0 {
            (ops.1)(&mut self.3, self.1, self.2)
        }
    }
}
#[repr(u64)]
pub enum Payload {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
    Callback(Handle),
    Message(Option<String>),
    Y,
    Z,
    AA,
    AB,
    AC,
    AD,
    AE,
    AF,
    AG,
    AH,
    AI,
    AJ,
    AK,
    Other(Box<dyn std::error::Error>),
}
#[no_mangle]
pub unsafe fn release(p: *mut Payload) {
    std::ptr::drop_in_place(p)
}
