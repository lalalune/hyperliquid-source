#![forbid(unsafe_code)]
//! Clean-room node #115 `z_forks/bincode-fork` two-pass `encode_to_vec` and
//! `[u8; N]` `VecWriter` encoder used by `RE-005-i3929-serialization-encode-to-vec-and-u8x20`.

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
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

pub struct VecWriter {
    pub inner: Vec<u8>,
}

impl VecWriter {
    #[inline(always)]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            inner: Vec::with_capacity(cap),
        }
    }

    #[inline(always)]
    pub fn collect(self) -> Vec<u8> {
        self.inner
    }
}

impl Writer for VecWriter {
    #[inline(always)]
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
    #[inline(always)]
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

    #[inline]
    fn writer(&mut self) -> &mut Self::W {
        &mut self.writer
    }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

impl<T: Encode + ?Sized> Encode for &T {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        std::hint::black_box(self);
        (**self).encode(encoder)
    }
}

#[inline(never)]
pub fn encode_u8_array<const N: usize, E: Encoder>(
    arr: &[u8; N],
    encoder: &mut E,
) -> Result<(), EncodeError> {
    encoder.writer().write(arr)
}

#[inline(never)]
pub fn encode_to_vec_ref<E: Encode>(
    val: &E,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut size_writer = EncoderImpl {
            writer: SizeWriter::default(),
            config,
        };
        val.encode(&mut size_writer)?;
        size_writer.into_writer().bytes_written
    };
    let mut vec_writer = EncoderImpl {
        writer: VecWriter::with_capacity(size),
        config,
    };
    val.encode(&mut vec_writer)?;
    Ok(vec_writer.into_writer().collect())
}

#[inline(never)]
pub fn encode_to_vec_val<E: Encode>(
    val: E,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut size_writer = EncoderImpl {
            writer: SizeWriter::default(),
            config,
        };
        val.encode(&mut size_writer)?;
        size_writer.into_writer().bytes_written
    };
    let mut vec_writer = EncoderImpl {
        writer: VecWriter::with_capacity(size),
        config,
    };
    val.encode(&mut vec_writer)?;
    Ok(vec_writer.into_writer().collect())
}
