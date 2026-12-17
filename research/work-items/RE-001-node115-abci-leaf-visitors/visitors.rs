#[repr(C)]
pub struct Node {
    tag: i64,
    buffer: *mut Vec<u8>,
}

#[no_mangle]
pub fn empty(_: *const (), dst: &Node) -> u8 {
    if dst.tag == i64::MIN { 4 } else { 0 }
}

#[inline(never)]
fn append(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&s.len().to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

#[no_mangle]
/// # Safety
/// For the leaf tag the buffer must point to an exclusively borrowed Vec.
/// This projection models the caller only, not the captured buffer layout.
pub unsafe fn name(s: &String, dst: &mut Node) -> u8 {
    if dst.tag != i64::MIN { return 0; }
    append(&mut *dst.buffer, s);
    4
}
