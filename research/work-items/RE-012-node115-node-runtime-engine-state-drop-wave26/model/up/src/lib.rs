use std::hint::black_box;

/// Opaque sink for the stand-in leaf drops.
#[inline(never)]
pub fn sink(line: u32, p: *mut u8) {
    black_box((line, p));
}

/// Lock registry removal (node 0x15516f0, reached through the GOT).
#[no_mangle]
#[inline(never)]
pub fn n115_15516f0(p: *mut u8) {
    sink(1, p)
}

/// Arc slow path (node 0x5a8c0f0, reached through the GOT).
#[no_mangle]
#[inline(never)]
pub extern "C" fn n115_5a8c0f0(p: *mut u8) {
    sink(2, p)
}
