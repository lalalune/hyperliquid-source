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
pub struct Owned(std::mem::ManuallyDrop<std::io::Error>);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { dispose(std::mem::ManuallyDrop::take(&mut self.0)) }
    }
}
#[inline(never)]
fn dispose(p: std::io::Error) {
    drop(p)
}
#[repr(C, u64)]
pub enum Nested {
    Text(Box<str>),
    Other(Owned),
    Empty([usize; 4]),
}
use std::mem::MaybeUninit as U;
#[repr(C)]
pub struct Action(u32, [u32; 59]);
#[repr(C)]
pub struct Value([usize; 8]);
#[repr(C)]
pub struct Global(Action, [usize; 4]);
extern "Rust" {
    fn drop_action(p: *mut Action);
    fn drop_value(p: *mut Value);
    fn drop_global(p: *mut Global);
}
impl Drop for Action {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_action(self) }
    }
}
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_value(self) }
    }
}
#[inline(never)]
unsafe fn global(p: *mut Global) {
    drop_global(p)
}
#[repr(C)]
pub struct ErrorSlot(u32, U<Box<Nested>>);
#[repr(C)]
pub union ResultSlot<T> {
    tag: u32,
    error: std::mem::ManuallyDrop<ErrorSlot>,
    ok: std::mem::ManuallyDrop<U<T>>,
}
#[repr(C)]
pub struct Pair(Action, Value);
#[no_mangle]
pub unsafe fn first(p: &mut ResultSlot<Global>) {
    if p.tag == 135 {
        (*p.error).1.assume_init_drop()
    } else {
        global((*p.ok).as_mut_ptr())
    }
}
#[no_mangle]
pub unsafe fn second(p: &mut ResultSlot<Pair>) {
    if p.tag == 134 {
        (*p.error).1.assume_init_drop()
    } else {
        (*p.ok).assume_init_drop()
    }
}
