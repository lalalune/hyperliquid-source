//! Node #115 expected type at visitor slots 0x640bb68 and 0x640bcc8.
#![forbid(unsafe_code)]
use core::fmt::{self, Write};

pub struct MessageVisitor;

impl MessageVisitor {
    #[inline(never)]
    pub fn expecting(&self, writer: &mut &mut dyn Write) -> fmt::Result {
        writer.write_str("a string")
    }
}
