//! Independent subset of the bincode-fork encoder model, with a vector writer. The primitive encoders carry no `#[inline]`:
//! rustc then leaves `bytes.len()` unfolded and LLVM emits the target's `cmp $-N; jae` overflow check.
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
pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}
pub trait Encode {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res;
}
/// Output buffer behind two configuration words, the vector at +0x10.
#[repr(C)]
pub struct VecWriter { pub inner: Vec<u8> }
impl Writer for VecWriter {
    /// An empty slice skips the copy; the length is read again after it.
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.inner.reserve(bytes.len());
        if !bytes.is_empty() {
            let start = self.inner.len();
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.inner.as_mut_ptr().add(start), bytes.len()) };
        }
        let start = self.inner.len();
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

/// Byte order argument of this crate copy's varint functions.
#[derive(Clone, Copy)]
pub enum Endian {
    Little,
    Big,
}
/// Stand-in for the separately registered callee 0x2935e30; only its call interface is modelled.
#[inline(never)]
pub fn varint_u64<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    if v < 251 {
        return w.write(&[v as u8]);
    }
    w.write(&[253])?;
    match order {
        Endian::Big => w.write(&v.to_be_bytes()),
        Endian::Little => w.write(&v.to_le_bytes()),
    }
}
pub fn varint_u32<W: Writer>(w: &mut W, order: Endian, v: u32) -> Res {
    if v < 251 {
        w.write(&[v as u8])
    } else {
        w.write(&[252])?;
        match order {
            Endian::Big => w.write(&v.to_be_bytes()),
            Endian::Little => w.write(&v.to_le_bytes()),
        }
    }
}
impl Encode for u32 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_u32(e.writer(), Endian::Little, *self)
    }
}
impl Encode for u64 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_u64(e.writer(), Endian::Little, *self)
    }
}
