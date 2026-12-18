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
}
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { error(self) }
    }
}
#[repr(C)]
pub struct Table([usize; 4], unsafe fn(*mut usize, usize, usize));
#[no_mangle]
pub unsafe fn first(p: &mut std::mem::MaybeUninit<[usize; 128]>) {
    let a = p.as_mut_ptr().cast::<usize>();
    #[cfg(flag)]
    if a.cast::<u8>().read() != 0 {
        return std::ptr::drop_in_place(a.add(1).cast::<Rmp>());
    }
    let row = a.add(BASE);
    let table = row.cast::<*const Table>().read();
    if !table.is_null() {
        ((*table).1)(row.add(3), row.add(1).read(), row.add(2).read())
    } else {
        #[cfg(not(flag))]
        std::ptr::drop_in_place(a.add(1).cast::<Rmp>());
    }
}
