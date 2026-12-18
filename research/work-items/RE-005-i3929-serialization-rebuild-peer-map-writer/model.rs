//! Independent subset of the bincode-fork encoder model, with a size-counting and a vector writer. The primitive encoders carry no
//! `#[inline]`: rustc then leaves `bytes.len()` unfolded and LLVM emits the target's `cmp $-N; jae` overflow check.
/// Eight variants in 32 bytes, so `Ok(())` is tag 8 as in the target. The variant names are placeholders.
pub enum EncodeError {
    UnexpectedEnd,
    LimitExceeded,
    Io { inner: usize, index: usize },
    InvalidCharEncoding,
    Other(&'static str),
    OtherString(String),
    ArrayLengthMismatch { required: usize, found: usize },
    Serde(String),
}
pub type Res = Result<(), EncodeError>;

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Res;
}
pub struct SizeWriter {
    pub bytes_written: usize,
}
impl Writer for SizeWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}
/// Configuration words, then the counter at +0x10.
#[repr(C)]
pub struct Sizer {
    pub config: [u64; 2],
    pub writer: SizeWriter,
}
impl Encoder for Sizer {
    type W = SizeWriter;
    #[inline]
    fn writer(&mut self) -> &mut SizeWriter {
        &mut self.writer
    }
}
pub trait Encode {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res;
}

macro_rules! varint {
    ($name:ident, $t:ty) => {
        #[inline(never)]
        pub fn $name<W: Writer>(w: &mut W, v: $t) -> Res {
            if v < 251 {
                w.write(&[v as u8])
            } else if v <= u16::MAX as $t {
                w.write(&[251])?;
                w.write(&(v as u16).to_le_bytes())
            } else if v <= u32::MAX as $t {
                w.write(&[252])?;
                w.write(&(v as u32).to_le_bytes())
            } else {
                w.write(&[253])?;
                w.write(&(v as u64).to_le_bytes())
            }
        }
    };
}
varint!(varint_usize, usize);
varint!(varint_u64, u64);

impl Encode for u8 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(&[*self])
    }
}
/// Collection lengths go through the usize varint here.
#[inline]
pub fn length<E: Encoder>(e: &mut E, n: usize) -> Res {
    varint_usize(e.writer(), n)
}
/// Output buffer behind two configuration words, the vector at +0x10.
#[repr(C)]
pub struct VecWriter { pub inner: Vec<u8> }
impl Writer for VecWriter {
    /// Cache the append offset before copying; preserve it through set_len.
    /// This resolves the 902-byte baseline mismatch against the 886-byte target.
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.inner.reserve(bytes.len());
        let start = self.inner.len();
        if !bytes.is_empty() {
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.inner.as_mut_ptr().add(start), bytes.len()) };
        }
        unsafe { self.inner.set_len(start + bytes.len()) };
        Ok(())
    }
}
#[repr(C)]
pub struct Buffer { pub config: [u64; 2], pub writer: VecWriter }
impl Encoder for Buffer {
    type W = VecWriter;
    #[inline]
    fn writer(&mut self) -> &mut VecWriter { &mut self.writer }
}
