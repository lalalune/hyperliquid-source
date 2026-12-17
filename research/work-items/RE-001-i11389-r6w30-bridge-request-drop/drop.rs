// MIT. Independently authored from node #115 cleanup control flow.
#![allow(improper_ctypes)]
extern "Rust" { fn nested_boundary(p: *mut u8); }
// Opaque link boundary, not a recovered implementation of the callee.
#[inline(never)]
unsafe fn nested_drop(p: *mut u8) { nested_boundary(p) }
extern "C" { fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32); }
/// Valid tagged storage only: tag 0..7, aligned storage for referenced words.
/// For tag 7 capacity*32 must describe its live allocation. No ownership claim
/// is made for the private Rust enum; this is a layout-level cleanup adapter.
#[no_mangle]
pub unsafe fn request_drop(p: *mut u8) {
    match *p {
        0|1|2|3|5 => (),
        4 => nested_drop(p.add(8)),
        6 => nested_drop(p.add(16)),
        7 => {
            let capacity = *(p.add(16) as *const usize);
            if capacity != 0 {
                _rjem_sdallocx(*(p.add(24) as *const *mut u8), capacity.wrapping_mul(32), 0);
            }
        },
        _ => core::hint::unreachable_unchecked(),
    }
}
