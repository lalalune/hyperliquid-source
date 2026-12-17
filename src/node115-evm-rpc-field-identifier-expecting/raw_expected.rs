//! Node #115 RawValue expected type at visitor slot 0x640bca8.
#![forbid(unsafe_code)]
use core::fmt::{self, Write};

pub struct RawVisitor;

impl RawVisitor {
    #[inline(never)]
    pub fn expecting(&self, writer: &mut &mut dyn Write) -> fmt::Result {
        writer.write_str("raw value")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Reject;
    impl Write for Reject {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    #[test]
    fn forwards_write_result() {
        let mut output = String::from("expected ");
        RawVisitor
            .expecting(&mut (&mut output as &mut dyn Write))
            .unwrap();
        assert_eq!(output, "expected raw value");
        assert!(RawVisitor
            .expecting(&mut (&mut Reject as &mut dyn Write))
            .is_err());
    }
}
