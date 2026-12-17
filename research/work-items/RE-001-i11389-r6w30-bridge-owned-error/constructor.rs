// Independently authored; MIT. Observed output layout, not recovered private type.
use std::{fmt, mem::MaybeUninit};
#[repr(C)]
pub struct ErrorRecord { pub tag: u8, pub text: String }
#[no_mangle]
#[inline(never)]
pub fn construct(out: &mut MaybeUninit<ErrorRecord>, args: fmt::Arguments<'_>) {
    unsafe {
        let p = out.as_mut_ptr();
        std::ptr::addr_of_mut!((*p).text).write(fmt::format(args));
        std::ptr::addr_of_mut!((*p).tag).write(6);
    }
}
fn main() { }
#[cfg(test)]
mod tests {
    use super::*;
    fn get(args: fmt::Arguments<'_>) -> ErrorRecord {
        let mut out = MaybeUninit::uninit();
        construct(&mut out, args);
        unsafe { out.assume_init() }
    }
    #[test] fn literals_and_layout() {
        assert_eq!(std::mem::size_of::<ErrorRecord>(), 32);
        assert_eq!(std::mem::offset_of!(ErrorRecord, text), 8);
        for value in [get(format_args!("")), get(format_args!("x")), get(format_args!("a\0é🙂"))] {
            assert_eq!(value.tag, 6);
            assert!(value.text.capacity() >= value.text.len());
        }
        assert_eq!(get(format_args!("")).text, "");
        assert_eq!(get(format_args!("a\0é🙂")).text, "a\0é🙂");
    }
    #[test] fn dynamic_owned_boundaries() {
        for n in [0,1,7,8,15,16,255,256,65536] {
            let input = "é".repeat(n);
            let result = get(format_args!("invalid type: {}, expected {}", input, "a string"));
            let expected = format!("invalid type: {}, expected a string", input);
            drop(input);
            assert_eq!(result.tag, 6);
            assert_eq!(result.text, expected);
        }
        assert_eq!(get(format_args!("{} {}", u64::MAX, i64::MIN)).text,
                   "18446744073709551615 -9223372036854775808");
    }
}
