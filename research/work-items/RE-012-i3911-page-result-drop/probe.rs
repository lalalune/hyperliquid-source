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

#[inline(never)]
fn release(p: std::io::Error) {
    drop(p)
}
pub struct Owner(std::mem::ManuallyDrop<std::io::Error>);
impl Drop for Owner {
    fn drop(&mut self) {
        // Owner exclusively holds the live error. Drop takes it once.
        unsafe { release(std::mem::ManuallyDrop::take(&mut self.0)) }
    }
}
#[repr(u8)]
pub enum Tag {
    Empty0,
    Empty1,
    Empty2,
    Empty3,
    Empty4,
    Empty5,
    Empty6,
    Empty7,
    Empty8,
    Empty9,
    Empty10,
    Empty11,
    Empty12,
    Empty13,
    Empty14,
    Other(usize, Owner) = 15,
    Skip = 16,
    Text(String) = 17,
}
pub type Payload = Option<Vec<(Box<[u8]>, Box<[u8]>)>>;
/// # Safety
/// The caller must keep the destroyed value from being used or dropped again.
#[no_mangle]
pub unsafe fn first(p: &mut Result<Payload, Tag>) {
    std::ptr::drop_in_place(p)
}
