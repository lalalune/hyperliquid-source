//! Clean-room model of the bincode fork two-pass encode: size the value, allocate once, encode into the Vec.
//! reserve_users keeps a second element size for RawVecInner::reserve, so its size and align arguments stay explicit.
#[non_exhaustive]
#[derive(Debug)]
pub enum EncodeError {
    UnexpectedEnd,
    RefCellAlreadyBorrowed {
        inner: core::cell::BorrowError,
        type_name: &'static str,
    },
    Other(&'static str),
    OtherString(String),
    InvalidPathCharacters,
    Io {
        inner: std::io::Error,
        index: usize,
    },
    LockFailed {
        type_name: &'static str,
    },
    InvalidSystemTime {
        inner: std::time::SystemTimeError,
        time: Box<std::time::SystemTime>,
    },
}

#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

#[derive(Default)]
pub struct SizeWriter {
    pub bytes_written: usize,
}

impl Writer for SizeWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

pub struct VecWriter {
    pub inner: Vec<u8>,
}

impl VecWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self { inner: Vec::with_capacity(cap) }
    }
    pub fn collect(self) -> Vec<u8> {
        self.inner
    }
}

impl Writer for VecWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.inner.extend_from_slice(bytes);
        Ok(())
    }
}

pub struct EncoderImpl<W: Writer, C> {
    pub writer: W,
    pub config: C,
}

impl<W: Writer, C> EncoderImpl<W, C> {
    pub const fn new(writer: W, config: C) -> Self { Self { writer, config } }
    pub fn into_writer(self) -> W {
        self.writer
    }
}

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}

impl<W: Writer, C> Encoder for EncoderImpl<W, C> {
    type W = W;
    fn writer(&mut self) -> &mut Self::W {
        &mut self.writer
    }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

impl<T: Encode> Encode for std::sync::Arc<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        (**self).encode(e)
    }
}

#[inline(never)]
pub fn varint_u64<W: Writer>(w: &mut W, v: u64) -> Result<(), EncodeError> {
    if v < 251 {
        w.write(&[v as u8])
    } else {
        w.write(&[253])?;
        w.write(&v.to_le_bytes())
    }
}

#[inline(never)]
pub fn encode_to_vec_ref<E: Encode>(
    val: &E,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut size_writer = EncoderImpl::new(SizeWriter::default(), config);
        val.encode(&mut size_writer)?;
        size_writer.into_writer().bytes_written
    };
    let writer = VecWriter::with_capacity(size);
    let mut vec_writer = EncoderImpl::new(writer, config);
    val.encode(&mut vec_writer)?;
    Ok(vec_writer.into_writer().collect())
}
#[inline(never)]
pub fn encode_to_vec_val<E: Encode>(
    val: E,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut size_writer = EncoderImpl::new(SizeWriter::default(), config);
        val.encode(&mut size_writer)?;
        size_writer.into_writer().bytes_written
    };
    let writer = VecWriter::with_capacity(size);
    let mut vec_writer = EncoderImpl::new(writer, config);
    val.encode(&mut vec_writer)?;
    Ok(vec_writer.into_writer().collect())
}
#[inline(never)]
pub fn varint_usize<W: Writer>(w: &mut W, v: usize) -> Result<(), EncodeError> {
    if v < 251 { w.write(&[v as u8]) } else { w.write(&[253])?; w.write(&(v as u64).to_le_bytes()) }
}
pub fn varint_u32<W: Writer>(w: &mut W, v: u32) -> Result<(), EncodeError> {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as u32 { w.write(&[251])?; w.write(&(v as u16).to_le_bytes()) }
    else { w.write(&[252])?; w.write(&v.to_le_bytes()) }
}
impl Encode for u32 { fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { varint_u32(e.writer(), *self) } }
impl Encode for u8 { fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { e.writer().write(&[*self]) } }
#[inline(never)]
pub fn reserve_users(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) { a.reserve(n); b.reserve(n + 1); }
