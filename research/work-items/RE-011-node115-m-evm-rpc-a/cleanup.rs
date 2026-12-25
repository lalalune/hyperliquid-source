// MIT. Static compiler probes. External calls represent unresolved boundaries.
use handles::Semaphore;
use std::{ptr, sync::Arc};

extern "C" {
    fn free_bytes(data: *mut u8, size: usize, flags: u32);
}
extern "Rust" {
    fn unregister(lock: &mut Lock);
    fn release_children(state: &mut Children);
}

#[repr(C)]
struct Storage {
    capacity: usize,
    data: *mut u8,
    length: usize,
}
impl Drop for Storage {
    fn drop(&mut self) {
        if self.capacity != 0 {
            unsafe { free_bytes(self.data, self.capacity, 0) }
        }
    }
}

#[repr(C)]
struct Resource {
    table: *const unsafe fn(*mut Resource),
}
#[repr(C)]
struct Callback {
    object: *mut Resource,
    state: [usize; 2],
}
impl Drop for Callback {
    fn drop(&mut self) {
        if !self.object.is_null() {
            unsafe { (*(*self.object).table)(self.object) }
        }
    }
}
#[repr(C)]
pub struct Limiter {
    allocation: Storage,
    settings: [usize; 7],
    callback: Callback,
    first: Arc<Semaphore>,
    first_limit: usize,
    second: Arc<Semaphore>,
    second_limit: usize,
}
#[repr(C)]
struct Lock([usize; 5]);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe { unregister(self) }
    }
}
#[repr(C)]
struct Children(usize); // Opaque address marker. Extent unknown.
#[inline(never)]
fn drop_nested(state: &mut Children) {
    unsafe { release_children(state) }
}
impl Drop for Children {
    fn drop(&mut self) {
        drop_nested(self)
    }
}
#[repr(C)]
pub struct Router {
    prefix: [usize; 2],
    lock: Lock,
    children: Children,
}
#[no_mangle]
pub unsafe fn drop_limiter(state: *mut Limiter) {
    ptr::drop_in_place(state)
}
#[no_mangle]
pub unsafe fn drop_router(state: *mut Router) {
    ptr::drop_in_place(state)
}
