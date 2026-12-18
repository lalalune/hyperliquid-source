// SPDX-License-Identifier: MIT
//! The diagnostic expectation shared by seven Node #115 UserState readers.
//! This recovers only the formatter, not UserState's fields or decoder.
#![forbid(unsafe_code)]
use core::fmt;

pub struct UserStateExpectation;
impl fmt::Display for UserStateExpectation {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("struct UserState")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn writes_exact_target_literal_without_format_padding() {
        assert_eq!(format!("{}", UserStateExpectation), "struct UserState");
        assert_eq!(format!("{:>30.3}", UserStateExpectation), "struct UserState");
    }

    #[test]
    fn forwards_writer_failure_without_a_second_write() {
        struct Reject { calls: usize }
        impl Write for Reject {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.calls += 1;
                assert_eq!(text, "struct UserState");
                Err(fmt::Error)
            }
        }
        let mut writer = Reject { calls: 0 };
        assert!(write!(&mut writer, "{}", UserStateExpectation).is_err());
        assert_eq!(writer.calls, 1);
    }
}
