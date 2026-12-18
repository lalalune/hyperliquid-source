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
#[repr(C)]
pub struct Record(String, [usize; 7], Option<Handle>, [usize; 2]);
#[no_mangle]
pub unsafe fn second(p: &mut Record) {
    std::ptr::drop_in_place(p)
}
pub struct Handle(std::ptr::NonNull<Header>);
pub struct Header(&'static unsafe fn(*mut Header));
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().0)(self.0.as_ptr()) }
    }
}
const _: () = assert!(std::mem::size_of::<Record>() == 104);
