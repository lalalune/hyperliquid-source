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
#[repr(u8)]
pub enum Rmp {
    A(Owned),
    B(Owned),
    C,
    D,
    E,
    F(String),
    G(String),
    H,
    I,
}
#[repr(C)]
pub struct Owned(usize);
extern "Rust" {
    fn error(p: *mut Owned);
    fn tree(p: *mut Tree);
}
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { error(self) }
    }
}
#[repr(C)]
pub struct Tree([usize; 3]);
impl Drop for Tree {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { tree(self) }
    }
}
#[repr(C)]
pub struct Row([usize; WORDS], Owned);
pub enum Map {
    List(std::collections::VecDeque<Row>),
    Tree(Tree),
}
#[no_mangle]
pub unsafe fn first(p: &mut std::mem::MaybeUninit<Result<Map, Rmp>>) {
    let a = p.as_mut_ptr().cast::<usize>();
    if a.cast::<u8>().read() != 0 {
        std::ptr::drop_in_place(a.add(1).cast::<Rmp>())
    } else if a.add(1).read() == 1 << 63 {
        std::ptr::drop_in_place(a.add(2).cast::<Tree>())
    } else {
        let _guard = Guard(a.add(1).read(), a);
        destroy(&mut *a.add(1).cast::<std::collections::VecDeque<Row>>())
    }
}
struct Guard(usize, *mut usize);
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            drop(Vec::<Row>::from_raw_parts(
                self.1.add(2).read() as *mut Row,
                0,
                self.0,
            ))
        }
    }
}
extern "Rust" {
    fn drain(p: *mut std::collections::VecDeque<Row>);
}
#[inline(never)]
unsafe fn destroy(p: &mut std::collections::VecDeque<Row>) {
    drain(p)
}
