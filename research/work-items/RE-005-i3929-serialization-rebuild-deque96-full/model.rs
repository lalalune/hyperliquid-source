//! MIT. Adapted from serialization-size-frontier-wave1/harness/lib.rs.
//! Executable scalar and four-word implementations, no opaque helper stand-ins.
#[derive(Debug)]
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Endian { Little, Big }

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
    const IS_U8: bool = false;
    fn encode<E: Encoder>(&self, e: &mut E) -> Res;
}

#[inline(never)]
pub fn varint_usize<W: Writer>(w: &mut W, v: usize) -> Res {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as usize { w.write(&[251])?; w.write(&(v as u16).to_le_bytes()) }
    else if v <= u32::MAX as usize { w.write(&[252])?; w.write(&(v as u32).to_le_bytes()) }
    else { w.write(&[253])?; w.write(&(v as u64).to_le_bytes()) }
}

#[inline(never)]
pub fn varint_u64<W: Writer>(w: &mut W, v: u64) -> Res {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as u64 { w.write(&[251])?; w.write(&(v as u16).to_le_bytes()) }
    else if v <= u32::MAX as u64 { w.write(&[252])?; w.write(&(v as u32).to_le_bytes()) }
    else { w.write(&[253])?; w.write(&v.to_le_bytes()) }
}

#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    if v < 251 { return w.write(&[v as u8]); }
    if v <= u16::MAX as u64 {
        w.write(&[251])?;
        return match order { Endian::Little => w.write(&(v as u16).to_le_bytes()), Endian::Big => w.write(&(v as u16).to_be_bytes()) };
    }
    if v <= u32::MAX as u64 {
        w.write(&[252])?;
        return match order { Endian::Little => w.write(&(v as u32).to_le_bytes()), Endian::Big => w.write(&(v as u32).to_be_bytes()) };
    }
    w.write(&[253])?;
    match order { Endian::Little => w.write(&v.to_le_bytes()), Endian::Big => w.write(&v.to_be_bytes()) }
}

#[inline]
pub fn length<E: Encoder>(e: &mut E, n: usize) -> Res { varint_usize(e.writer(), n) }

#[inline]
pub fn length_ordered<E: Encoder>(e: &mut E, n: usize) -> Res { varint_u64_ordered(e.writer(), Endian::Little, n as u64) }

impl Encode for u8 {
    const IS_U8: bool = true;
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { e.writer().write(&[*self]) }
}
impl Encode for usize {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_usize(e.writer(), *self) }
}
impl Encode for u64 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_u64_ordered(e.writer(), Endian::Little, *self) }
}
impl<T: Encode> Encode for &T {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { (**self).encode(e) }
}
impl<T: Encode, const N: usize> Encode for [T; N] {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if T::IS_U8 {
            let bytes: &[u8] = unsafe { core::slice::from_raw_parts(self.as_ptr().cast(), N) };
            e.writer().write(bytes)
        } else {
            for item in self { item.encode(e)?; }
            Ok(())
        }
    }
}
impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e)?; self.1.encode(e)?; Ok(()) }
}

/// Four compact words, corresponding to the complete helper at 0x2788050.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limbs<T>(pub [T; 4]);
impl<T: Encode> Encode for Limbs<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        for v in &self.0 { v.encode(e)?; }
        Ok(())
    }
}
#[repr(C)]
pub struct Fields<A, B, C> { pub r: A, pub s: B, pub v: C }
impl<A: Encode, B: Encode, C: Encode> Encode for Fields<A, B, C> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.r.encode(e)?; self.s.encode(e)?; self.v.encode(e)?; Ok(())
    }
}
