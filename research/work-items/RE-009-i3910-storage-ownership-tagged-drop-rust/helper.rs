// SPDX-License-Identifier: MIT
// Independently authored from the recorded #115 ABI and ownership contract.
#![allow(clippy::missing_safety_doc)]
#[repr(C)]
pub struct Metadata {
    pub callback: Option<unsafe fn(*mut u8)>,
    pub size: usize,
    pub align: usize,
}
#[repr(C)]
pub struct Wrapper {
    pub payload: *mut u8,
    pub metadata: *const Metadata,
    pub unread: usize,
}
unsafe extern "C" {
    fn storage_release(pointer: *mut u8, size: usize, flags: u32);
}
struct Cleanup {
    wrapper: *mut Wrapper,
    payload: *mut u8,
    metadata: *const Metadata,
}
impl Drop for Cleanup {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let size = (*self.metadata).size;
            if size != 0 {
                let align = (*self.metadata).align;
                let flags = if align <= size && align <= 16 { 0 } else { align.trailing_zeros() };
                storage_release(self.payload, size, flags);
            }
            storage_release(self.wrapper.cast(), 24, 0);
        }
    }
}
// Preconditions: input is readable; tag 1 denotes a live aligned Wrapper + 1,
// readable metadata and valid payload. Release must not unwind. Other tags
// need no payload. The callback may unwind; Cleanup then releases both blocks.
#[no_mangle]
pub unsafe fn tagged_drop(input: *const usize) {
    let word = *input;
    match word & 3 {
        0 | 2 | 3 => (),
        _ => {
            let wrapper = word.wrapping_sub(1) as *mut Wrapper;
            let cleanup = Cleanup {
                wrapper,
                payload: (*wrapper).payload,
                metadata: (*wrapper).metadata,
            };
            if let Some(callback) = (*cleanup.metadata).callback {
                callback(cleanup.payload);
            }
            drop(cleanup);
        }
    }
}
