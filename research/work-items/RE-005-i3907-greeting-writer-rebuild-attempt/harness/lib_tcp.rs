//! Bincode-fork encoder model (varints with a byte-order argument, Vec<u8> writer) for node 115 0x2cd6de0.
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
impl Encode for u32 { fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_u32_ordered(e.writer(), Endian::Little, *self) } }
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
pub struct VecWriter { pub inner: Vec<u8> }
impl Writer for VecWriter {
    #[cfg_attr(neg, inline)]
    fn write(&mut self, bytes: &[u8]) -> Res { self.inner.extend_from_slice(bytes); Ok(()) }
}
#[repr(C)]
pub struct Vecer { pub config: [u64; 2], pub writer: VecWriter }
impl Encoder for Vecer {
    type W = VecWriter;
    #[inline]
    fn writer(&mut self) -> &mut VecWriter { &mut self.writer }
}
#[cfg_attr(vinline, inline)]
pub fn varint_u32_ordered<W: Writer>(w: &mut W, order: Endian, v: u32) -> Res {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as u32 { w.write(&[251])?; match order { Endian::Big => w.write(&(v as u16).to_be_bytes()), Endian::Little => w.write(&(v as u16).to_le_bytes()) } }
    else { w.write(&[252])?; match order { Endian::Big => w.write(&v.to_be_bytes()), Endian::Little => w.write(&v.to_le_bytes()) } }
}
pub fn inner_tag<E: Encoder>(v: u32, e: &mut E) -> Res { v.encode(e) }
#[inline(never)]
pub fn reserve_users(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) { a.reserve(n); b.reserve(n + 1); }
impl Encode for u8 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { e.writer().write(&[*self]) }
}
impl<T: Encode> Encode for &T {
    #[cfg_attr(ref_never, inline(never))]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { (**self).encode(e) }
}
impl Encode for bool {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        #[cfg(bool_u8)]
        { (*self as u8).encode(e) }
        #[cfg(not(bool_u8))]
        { e.writer().write(&[*self as u8]) }
    }
}
