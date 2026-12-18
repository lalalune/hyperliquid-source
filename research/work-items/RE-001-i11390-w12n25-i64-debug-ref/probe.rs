// SPDX-License-Identifier: MIT
#![crate_type = "lib"]
#[repr(C)]
pub struct Formatter { pub words: [usize; 2], pub flags: u32 }
extern "Rust" {
    fn decimal(value: &i64, f: *mut Formatter) -> bool;
    fn pad(f: *mut Formatter, positive: bool, prefix: &str, digits: &str) -> bool;
}
#[no_mangle]
pub unsafe fn recovered(value: &&i64, f: *mut Formatter) -> bool {
    let mut n = **value as u64;
    let flags = (*f).flags;
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 16];
    let mut pos: isize = 0;
    if flags & 0x2000000 != 0 {
        loop { let digit = (n & 15) as usize; n >>= 4; pos -= 1; buf.as_mut_ptr().offset(16 + pos).write(std::mem::MaybeUninit::new(*b"0123456789abcdef".get_unchecked(digit))); if n == 0 { break; } }
    } else if flags & 0x4000000 != 0 {
        loop { let digit = (n & 15) as usize; n >>= 4; pos -= 1; buf.as_mut_ptr().offset(16 + pos).write(std::mem::MaybeUninit::new(*b"0123456789ABCDEF".get_unchecked(digit))); if n == 0 { break; } }
    } else { return decimal(&*(&n as *const u64 as *const i64), f); }
    pad(f, true, "0x", std::str::from_utf8_unchecked(std::slice::from_raw_parts(buf.as_ptr().offset(16 + pos).cast(), (-pos) as usize)))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct State { expected: String, decimal: bool, error: bool, calls: usize }
    #[export_name = "decimal"]
    unsafe fn decimal_mock(value: &i64, f: *mut Formatter) -> bool {
        let state = &mut *((*f).words[0] as *mut State);
        assert!(state.decimal);
        assert_eq!(value.to_string(), state.expected);
        state.calls += 1;
        state.error
    }
    #[export_name = "pad"]
    unsafe fn pad_mock(f: *mut Formatter, positive: bool, prefix: &str, digits: &str) -> bool {
        let state = &mut *((*f).words[0] as *mut State);
        assert!(!state.decimal);
        assert!(positive);
        assert_eq!(prefix, "0x");
        assert_eq!(digits, state.expected);
        state.calls += 1;
        state.error
    }
    #[test]
    fn boundaries_flags_and_failures() {
        let mut values = vec![0i64, 1, -1, i64::MIN, i64::MAX];
        for bit in 0..64 {
            let n = 1u64 << bit;
            for v in [n.wrapping_sub(1), n, n.wrapping_add(1)] {
                values.push(v as i64);
                values.push((v as i64).wrapping_neg());
            }
        }
        for n in 0..=19 { let v=10u64.pow(n); for d in [v-1,v,v+1] { values.push(d as i64); values.push((d as i64).wrapping_neg()); } }
        let mut seed = 0x123456789abcdef0u64;
        for _ in 0..1000 { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; values.push(seed as i64); }
        values.sort(); values.dedup();
        let mut checks = 0;
        for value in values {
            for flags in [0, 1, 0x2000000, 0x4000000, 0x6000000, 0x82000001, 0x84000001] {
                for error in [false, true] {
                    let decimal = flags & 0x6000000 == 0;
                    let expected = if flags & 0x2000000 != 0 { format!("{value:x}") } else if flags & 0x4000000 != 0 { format!("{value:X}") } else { value.to_string() };
                    let mut state = State { expected, decimal, error, calls: 0 };
                    let mut f = Formatter { words: [&mut state as *mut State as usize, 0x1234], flags };
                    let before = value;
                    assert_eq!(unsafe { recovered(&&value, &mut f) }, error);
                    assert_eq!(state.calls, 1);
                    assert_eq!(value, before);
                    assert_eq!(f.flags, flags);
                    assert_eq!(f.words[1], 0x1234);
                    checks += 1;
                }
            }
        }
        println!("boundary/flag/helper-error checks: {checks}");
    }
}
