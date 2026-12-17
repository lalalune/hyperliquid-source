// SPDX-License-Identifier: MIT
// Independently authored from node #115 instructions at 0x2506ac0.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Cursor { pub words: [usize; 9] }
#[repr(C)]
pub struct Destination {
    pub published_length: *mut usize,
    pub initial_length: usize,
    pub allocation: *mut [u8; 20],
}
extern "C-unwind" { fn next_key(cursor: *mut Cursor) -> *const [u8; 20]; }
struct Publish { destination: *mut usize, length: usize }
impl Drop for Publish {
    fn drop(&mut self) { unsafe { *self.destination = self.length; } }
}
/// Caller supplies an initialized 72-byte cursor and sufficient writable storage
/// for initial_length plus all returned keys. Keys must not alias the destination.
/// The next-key helper owns iterator validity and returns null on exhaustion.
#[no_mangle]
pub unsafe fn collect_history_keys(input: &Cursor, output: &Destination) {
    let mut cursor = *input;
    let mut guard = Publish { destination: output.published_length, length: output.initial_length };
    let mut destination = output.allocation.add(guard.length);
    loop {
        let key = next_key(&mut cursor);
        if key.is_null() { break; }
        core::ptr::copy_nonoverlapping(key, destination, 1);
        guard.length += 1;
        destination = destination.add(1);
    }
}
