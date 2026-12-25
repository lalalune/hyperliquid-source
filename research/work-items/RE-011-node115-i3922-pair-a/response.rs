// MIT. Object-only ABI probe for the EVM RPC response copy.
use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr::{copy_nonoverlapping, NonNull};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_sdallocx(data: *mut u8, size: usize, flags: i32);
}

// Only byte storage participates in this probe. Pair String and Box<str>
// deallocation with the same byte allocator used for their payloads.
struct Bytes;
#[global_allocator]
static HEAP: Bytes = Bytes;
unsafe impl GlobalAlloc for Bytes {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() == 1 {
            _rjem_malloc(layout.size())
        } else {
            System.alloc(layout)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if layout.align() == 1 {
            _rjem_sdallocx(p, layout.size(), 0);
        } else {
            System.dealloc(p, layout);
        }
    }
}

// Pass-through witness for the by-value response and boxed raw JSON text.
#[repr(C)]
pub struct Response([u64; 7]);
extern "Rust" {
    fn into_json(response: Response) -> Box<str>;
    fn handle_error(alignment_or_zero: usize, size: usize) -> !;
}

/// Requires the response consumer and allocator contracts described above.
/// Only the compiler object is used. No implementation is linked or invoked.
#[no_mangle]
pub unsafe fn copy_json(response: Response) -> String {
    let text = into_json(response);
    let len = text.len();
    if len > isize::MAX as usize {
        handle_error(0, len)
    } else {
        // Layout experiment only. This does not estimate input frequencies.
        #[cfg(not(unhinted))]
        std::hint::cold_path();
    }
    let data = if len == 0 {
        NonNull::<u8>::dangling().as_ptr()
    } else {
        let dst = _rjem_malloc(len);
        if dst.is_null() {
            handle_error(1, len)
        }
        copy_nonoverlapping(text.as_ptr(), dst, len);
        dst
    };
    drop(text);
    // The copy preserves UTF-8, has exactly len bytes of capacity, and owns
    // its allocation independently of the incoming box.
    String::from_raw_parts(data, len, len)
}
