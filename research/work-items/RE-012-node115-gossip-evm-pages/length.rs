//! Checked byte counter and resizable buffer. These two shared helpers
//! are already counted by the #115 ThinLTO wave 2 packet.
#[path = "../../../src/bincode-fork/src/error.rs"]
mod error;
pub use error::EncodeError;
pub trait Writer {
    fn write(&mut self, data: &[u8]) -> Result<(), EncodeError>;
}
impl Writer for Vec<u8> {
    #[inline]
    fn write(&mut self, data: &[u8]) -> Result<(), EncodeError> {
        self.extend_from_slice(data);
        Ok(())
    }
}
impl Writer for usize {
    #[inline]
    fn write(&mut self, data: &[u8]) -> Result<(), EncodeError> {
        *self += data.len();
        Ok(())
    }
}

#[inline(never)]
pub fn length<W: Writer>(bytes: &mut W, big: bool, n: u64) -> Result<(), EncodeError> {
    if n < 251 {
        bytes.write(&[n as u8])
    } else if n <= u16::MAX as u64 {
        bytes.write(&[251])?;
        let n = n as u16;
        if big {
            bytes.write(&n.to_be_bytes())
        } else {
            bytes.write(&n.to_le_bytes())
        }
    } else if n <= u32::MAX as u64 {
        bytes.write(&[252])?;
        let n = n as u32;
        if big {
            bytes.write(&n.to_be_bytes())
        } else {
            bytes.write(&n.to_le_bytes())
        }
    } else {
        bytes.write(&[253])?;
        if big {
            bytes.write(&n.to_be_bytes())
        } else {
            bytes.write(&n.to_le_bytes())
        }
    }
}
