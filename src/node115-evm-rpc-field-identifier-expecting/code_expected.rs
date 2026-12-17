//! Node #115 expected type at visitor slot 0x640bed8.
#![forbid(unsafe_code)]
use core::fmt::{self, Write};

pub struct CodeVisitor;

impl CodeVisitor {
    #[inline(never)]
    pub fn expecting(&self, writer: &mut &mut dyn Write) -> fmt::Result {
        writer.write_str("i32")
    }
}
