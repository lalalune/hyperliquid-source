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
/// Configuration words, then a pointer to the counter at +0x10.
pub struct RefSizer<'a> {
    pub writer: &'a mut SizeWriter,
    pub config: Option<usize>,
}
impl Encoder for RefSizer<'_> {
    type W = SizeWriter;
    #[inline]
    fn writer(&mut self) -> &mut SizeWriter {
        self.writer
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

varint!(varint_u64, u64);

impl Encode for Vec<u8> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_u64(e.writer(), self.len() as u64)?;
        e.writer().write(self)?;
        Ok(())
    }
}

impl<T: Encode> Encode for std::sync::Arc<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
    }
}
