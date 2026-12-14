//! Node #115 `evm_rpc` serde field-identifier `Visitor::expecting` bodies.
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`),
//! complete `.eh_frame` FDEs `0x174c730..0x174c749` and `0x17577e0..0x17577f9`
//! (25 B each).
//!
//! Both target bodies ignore `self`, load the `(data, vtable)` pair stored in the
//! first two words of the formatter argument, and tail-call the vtable slot at
//! `+0x18` with the 16-byte text `field identifier`. That is what
//! `#[derive(Deserialize)]` emits for a struct's private field visitor once
//! `Formatter::write_str` is inlined.
#![forbid(unsafe_code)]

use core::fmt;

/// The leading `buf: &mut dyn fmt::Write` slot of `core::fmt::Formatter` as laid
/// out by rustc 1.95.0. The target reaches the writer through this slot directly;
/// the rest of the formatter is not touched by these bodies.
pub struct FormatterBuf<'a> {
    pub buf: &'a mut dyn fmt::Write,
}

/// Field visitor of a derived `Deserialize` implementation.
pub struct FieldVisitor;

impl FieldVisitor {
    /// `serde::de::Visitor::expecting` for a derived field identifier.
    #[inline(never)]
    pub fn expecting(&self, formatter: &mut FormatterBuf<'_>) -> fmt::Result {
        formatter.buf.write_str("field identifier")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_the_serde_field_identifier_text() {
        let mut out = String::new();
        FieldVisitor.expecting(&mut FormatterBuf { buf: &mut out }).unwrap();
        assert_eq!(out, "field identifier");
    }

    struct Failing;
    impl fmt::Write for Failing {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    #[test]
    fn propagates_writer_errors() {
        assert!(FieldVisitor.expecting(&mut FormatterBuf { buf: &mut Failing }).is_err());
    }
}
