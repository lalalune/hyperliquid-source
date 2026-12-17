//! Independent size-counting subset of the bincode-fork encoder model (byte-ordered u64 varint,
//! inline u32 fast path, outlined [u8; 32] helper) for node #115 enum encoder 0x2cd6aa0 (817 B).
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

pub enum Endian {
    Little,
    Big,
}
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
#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    if v < 251 {
        return w.write(&[v as u8]);
    }
    w.write(&[253])?;
    match order {
        Endian::Big => w.write(&v.to_be_bytes()),
        Endian::Little => w.write(&v.to_le_bytes()),
    }
}
impl Encode for u32 {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        let v = *self;
        if v < 251 {
            e.writer().write(&[v as u8])
        } else {
            varint_u64_ordered(e.writer(), Endian::Little, v as u64)
        }
    }
}
impl Encode for usize {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_u64_ordered(e.writer(), Endian::Little, *self as u64)
    }
}
impl Encode for [u8; 32] {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(self)
    }
}
impl Encode for Vec<u8> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        let len = self.len();
        varint_u64_ordered(e.writer(), Endian::Little, len as u64)?;
        e.writer().write(self.as_slice())?;
        Ok(())
    }
}
#[repr(C)]
pub struct PairUsize(pub usize, pub usize);
impl Encode for PairUsize {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)?;
        self.1.encode(e)?;
        Ok(())
    }
}
