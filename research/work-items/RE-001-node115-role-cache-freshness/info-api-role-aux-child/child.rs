#![no_main]
use std::mem::ManuallyDrop;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Writer {
    bytes: ManuallyDrop<Vec<u8>>,
    opaque: [u64; 10],
}

#[repr(C)]
struct Guard {
    bytes: Vec<u8>,
    opaque: [u64; 3],
}

extern "Rust" {
    fn writer_release(p: &mut Writer);
    fn notify(p: &mut Guard);
}

#[inline(never)]
fn dispose(p: &mut Writer) {
    unsafe { writer_release(p) }
}

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { notify(self) }
    }
}

#[repr(C)]
pub struct Child {
    bytes: Vec<u8>,
    guard: Guard,
    writer: ManuallyDrop<Option<Writer>>,
}

impl Drop for Child {
    fn drop(&mut self) {
        if let Some(w) = self.writer.as_mut() {
            dispose(w);
        }
    }
}

const _: () = assert!(std::mem::size_of::<Child>() == 176);

/// Safety: p must address an exclusively owned, initialized child.
#[no_mangle]
pub unsafe fn release(p: *mut Child) {
    std::ptr::drop_in_place(p)
}
