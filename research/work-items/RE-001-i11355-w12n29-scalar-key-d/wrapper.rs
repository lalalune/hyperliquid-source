// SPDX-License-Identifier: MIT
// Independent bounded ABI reconstruction. Helper implementations remain external.
#[repr(C)]
pub struct Pair { pub tag: u64, pub payload: u64 }
unsafe extern "C" {
    fn write_key(state: *mut u8, bytes: *const u8, len: usize) -> Pair;
    fn write_scalar(out: *mut u64, state: *mut u8, value: f64);
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scalar_key_d(out: *mut u64, state: *mut u8, value: f64) {
    unsafe {
        if *state.add(11) == 0 {
            write_scalar(out, state, value);
            return;
        }
        let result = write_key(state, b"d".as_ptr(), 1);
        if result.tag == 2 {
            write_scalar(out, state, value);
        } else {
            *out = 1 << 63;
            *out.add(1) = result.tag;
            *out.add(2) = result.payload;
        }
    }
}
