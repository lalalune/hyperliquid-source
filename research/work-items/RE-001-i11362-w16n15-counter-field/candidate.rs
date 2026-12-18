// SPDX-License-Identifier: MIT
// Independent reconstruction from #115 instructions. Opaque helper contracts.
#![allow(improper_ctypes)]
#[repr(C)]
pub struct Pair { pub tag: u64, pub payload: u64 }
unsafe extern "Rust" {
    fn emit_key(state: *mut u8, key: *const u8, len: usize) -> Pair;
    fn emit_value(out: *mut u64, value: *const u8, state: *mut u8);
}
#[unsafe(no_mangle)]
pub unsafe fn counter_field(out: *mut u64, state: *mut u8, key: *const u8, value: *const u8) {
    if unsafe { *state.add(11) } != 0 {
        let result = unsafe { emit_key(state, key, 1) };
        if result.tag != 2 {
            unsafe { out.write(1 << 63); out.add(1).write(result.tag); out.add(2).write(result.payload); }
            return;
        }
    }
    unsafe { emit_value(out, value, state) }
}

#[cfg(test)]
mod tests {
    use super::*;
    static mut TAG: u64 = 0;
    static mut PAYLOAD: u64 = 0;
    static mut KEY_CALLS: usize = 0;
    static mut VALUE_CALLS: usize = 0;
    static mut STATE: *mut u8 = core::ptr::null_mut();
    static mut KEY: *const u8 = core::ptr::null();
    static mut VALUE: *const u8 = core::ptr::null();
    #[unsafe(export_name = "emit_key")]
    unsafe fn mock_key(state: *mut u8, key: *const u8, len: usize) -> Pair {
        unsafe {
            assert!(state == STATE && key == KEY && len == 1);
            KEY_CALLS += 1;
            Pair { tag: TAG, payload: PAYLOAD }
        }
    }
    #[unsafe(export_name = "emit_value")]
    unsafe fn mock_value(out: *mut u64, value: *const u8, state: *mut u8) {
        unsafe {
            assert!(state == STATE && value == VALUE);
            VALUE_CALLS += 1;
            out.write(0x8000000000000004);
            // Unwritten payload words must survive the tail call.
        }
    }
    #[test]
    fn all_flag_bytes_and_result_boundaries() {
        let mut cases = 0;
        for flag in 0..=255u8 {
            for tag in [0, 1, 2, 3, 4, 1 << 63, u64::MAX] {
                for payload in [0, 1, 1 << 63, u64::MAX] {
                    let mut state = [0x55u8; 24]; state[11] = flag;
                    let key = [b't']; let value = [0x33u8; 24];
                    let mut guarded = [0x123456789abcdef0u64; 5];
                    unsafe {
                        TAG = tag; PAYLOAD = payload; KEY_CALLS = 0; VALUE_CALLS = 0;
                        STATE = state.as_mut_ptr(); KEY = key.as_ptr(); VALUE = value.as_ptr();
                        counter_field(guarded.as_mut_ptr().add(1), STATE, KEY, VALUE);
                        let fail = flag != 0 && tag != 2;
                        assert_eq!(KEY_CALLS as usize, usize::from(flag != 0));
                        assert_eq!(VALUE_CALLS as usize, usize::from(!fail));
                        if fail { assert_eq!(&guarded[1..4], &[1 << 63, tag, payload]); }
                        else { assert_eq!(&guarded[1..4], &[0x8000000000000004, 0x123456789abcdef0, 0x123456789abcdef0]); }
                    }
                    assert_eq!(guarded[0], 0x123456789abcdef0);
                    assert_eq!(guarded[4], 0x123456789abcdef0);
                    assert_eq!(state[11], flag);
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 7168);
        println!("7168 candidate ABI cases passed; captured target never executed");
    }
}
