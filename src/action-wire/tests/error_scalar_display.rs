//! RE-005 #3912. Borrowed numeric arguments at the action error writer boundary.
//! Compile this unit as a library for the independent #115 object comparison.
use std::fmt::{self, Display, Formatter};

pub struct Scalar<'a, T>(pub &'a T);

macro_rules! argument {
    ($ty:ty, $name:ident) => {
        #[cfg_attr(not(test), no_mangle)]
        pub fn $name(value: &Scalar<'_, $ty>, writer: &mut Formatter<'_>) -> fmt::Result {
            write!(writer, "{}", *value.0)
        }

        impl Display for Scalar<'_, $ty> {
            fn fmt(&self, writer: &mut Formatter<'_>) -> fmt::Result {
                $name(self, writer)
            }
        }
    };
}

argument!(u64, nonce);
argument!(f64, amount);
argument!(u32, index);

#[test]
fn borrowed_values_match_record_slots_at_exact_width() {
    use action_wire::error_display::{arguments, ArgumentSource};

    macro_rules! check {
        ($tag:expr, $slot:expr, $va:expr, $offset:expr, $value:expr, $expected:expr) => {{
            let arg = arguments($tag).unwrap()[$slot];
            assert_eq!(arg.formatter_va, $va);
            assert_eq!(arg.source, ArgumentSource::PayloadRef($offset));
            let mut record = vec![0xff; $offset];
            record[..2].copy_from_slice(&$tag.to_le_bytes());
            record.extend_from_slice(&$value.to_le_bytes());
            let text = Scalar(&$value).to_string();
            assert_eq!(text, $expected);
            assert_eq!(arg.scalar(&record), Some(text));
            record.pop();
            assert_eq!(arg.scalar(&record), None);
        }};
    }
    check!(205u16, 0, 0x44dbf30, 8, u64::MAX, "18446744073709551615");
    check!(203u16, 1, 0x44dbf30, 16, 0u64, "0");
    check!(201u16, 1, 0x46dd5e0, 4, u32::MAX, "4294967295");
    check!(108u16, 0, 0x44dbe80, 8, (-0.0f64), "-0");
    check!(108u16, 0, 0x44dbe80, 8, f64::INFINITY, "inf");
}
