//! 16-byte hash with fixed-hash style Debug (separate crate: its body is opaque to the caller crate).

/// 16-byte hash newtype (align 1): its Debug is write!(f, "{:#x}", self), as at #115 0x292c5d0.
pub struct H128(pub [u8; 16]);

impl core::fmt::LowerHex for H128 {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        if f.alternate() {
            f.write_str("0x")?;
        }
        for b in &self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

impl core::fmt::Debug for H128 {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "{:#x}", self)
    }
}

