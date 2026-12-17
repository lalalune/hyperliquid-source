//! RE-005 batch codec harness adapted from the MIT bincode_fork and forward-frame models.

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
    const COUNT: bool = false;
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

#[derive(Default)]
pub struct SizeWriter {
    pub bytes_written: usize,
}

impl Writer for SizeWriter {
    const COUNT: bool = true;
    #[inline]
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
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.inner.reserve(bytes.len());
        let start = self.inner.len();
        if !bytes.is_empty() {
            // SAFETY: reserve made room, and the borrowed input cannot alias the mutable Vec.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.inner.as_mut_ptr().add(start),
                    bytes.len(),
                )
            };
        }
        // SAFETY: the entire new suffix was initialized above, including the empty case.
        unsafe { self.inner.set_len(start + bytes.len()) };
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
    fn bytes(_: &[Self]) -> Option<&[u8]>
    where
        Self: Sized,
    {
        None
    }
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

pub type Res = Result<(), EncodeError>;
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

#[inline(never)]
pub fn measure_word<E: Encoder>(v: &u32, e: &mut E) -> Res {
    varint_u64(e.writer(), *v as u64)
}
impl Encode for u32 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if E::W::COUNT {
            measure_word(self, e)
        } else if *self < 251 {
            e.writer().write(&[*self as u8])
        } else {
            varint_u64(e.writer(), *self as u64)
        }
    }
}
impl Encode for usize {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_usize(e.writer(), *self)
    }
}
impl<T: Encode, const N: usize> Encode for [T; N] {
    #[inline]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if let Some(bytes) = T::bytes(self) {
            e.writer().write(bytes)
        } else {
            for item in self {
                item.encode(e)?;
            }
            Ok(())
        }
    }
}
impl<T: Encode> Encode for Vec<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        let len = self.len();
        varint_usize(e.writer(), len)?;
        if let Some(bytes) = T::bytes(self) {
            e.writer().write(bytes)?;
            return Ok(());
        }
        for item in self {
            item.encode(e)?;
        }
        Ok(())
    }
}
impl<T: Encode> Encode for std::sync::Arc<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
    }
}
impl Encode for u8 {
    fn bytes(v: &[Self]) -> Option<&[u8]> {
        Some(v)
    }
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(&[*self])
    }
}
