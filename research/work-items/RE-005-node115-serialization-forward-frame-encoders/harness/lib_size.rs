//! Independent size-counting subset of the bincode-fork encoder model for node #115
//! 0x581ec90 (ForwardFrame SizeWriter, 1,217 B) and 0x581dc30 (Body9 SizeWriter, 1,824 B).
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
    const IS_U8: bool = true;
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(&[*self])
    }
}
impl Encode for u32 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_u64(e.writer(), *self as u64)
    }
}
impl Encode for usize {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_usize(e.writer(), *self)
    }
}
impl<T: Encode, const N: usize> Encode for [T; N] {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if T::IS_U8 {
            let bytes: &[u8] = unsafe { core::slice::from_raw_parts(self.as_ptr().cast(), N) };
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
        if T::IS_U8 {
            let bytes: &[u8] = unsafe { core::slice::from_raw_parts(self.as_ptr().cast(), self.len()) };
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
