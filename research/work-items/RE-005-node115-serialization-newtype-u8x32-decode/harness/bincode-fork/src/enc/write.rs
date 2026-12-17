//! Byte sinks used by the encoder.
//!
//! Node #115 keeps one `core::panic::Location` for the size-counting sink:
//! path `z_forks/bincode-fork/src/enc/write.rs`, line 78, column 9. It is the
//! caller location of the overflow panic raised by `bytes_written += len`.
//! That path, line and column are an observation from the target `.data.rel.ro`
//! record and are the reason this module lives at this path and why the
//! addition below sits on line 78. They are not evidence for the wording or
//! length of the original file, which is unknown.
//!
//! Target copies of the record (all decoded from R_X86_64_RELATIVE pointers):
//!   0x642dbd0 0x643b688 0x6440bd8 0x64a1e28 0x64b0ef0 0x64bcb78
//! rebuild.py selects between them using functions outside the measured set.
//!
//! The sinks in this file are:
//!   * `SizeWriter`      counts bytes without storing them
//!   * `&mut T`          forwards to the referenced sink
//!   * `VecWriter`       appends to an owned vector
//!
//! Overflow checks are enabled in the release profile of the target, which is
//! what makes the counter addition observable as a panic site.











































use crate::EncodeError;

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

pub struct SizeWriter {
    pub bytes_written: usize,
}

impl Writer for SizeWriter {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

impl<T: Writer> Writer for &mut T {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        (**self).write(bytes)
    }
}

pub struct VecWriter {
    pub inner: Vec<u8>,
}

impl Writer for VecWriter {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.inner.extend_from_slice(bytes);
        Ok(())
    }
}
