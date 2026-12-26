// SPDX-License-Identifier: MIT
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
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

// Layout probe only. The two erased values may have different concrete types.
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::Mutex;
type Stream = BufWriter<File>;
type Handle = Box<dyn std::any::Any>;

pub struct Writer {
    pub buf: Stream,
    pub len: u64,
}

pub struct Appender {
    pub writer: Mutex<Option<Writer>>,
    pub path: PathBuf,
    pub append: bool,
    pub encoder: Handle,
    pub policy: Handle,
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Appender>() == 112 && align_of::<Appender>() == 8);
    assert!(offset_of!(Appender, path) == 0 && offset_of!(Appender, encoder) == 24);
    assert!(offset_of!(Appender, policy) == 40 && offset_of!(Appender, writer) == 56);
    assert!(size_of::<Writer>() == 40 && offset_of!(Writer, buf) == 0);
};

#[no_mangle]
pub fn cleanup() -> unsafe fn(*mut Appender) {
    std::ptr::drop_in_place::<Appender>
}
#[no_mangle]
pub fn error() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}
#[no_mangle]
pub fn flush() -> fn(&mut Stream) -> std::io::Result<()> {
    Stream::flush
}
