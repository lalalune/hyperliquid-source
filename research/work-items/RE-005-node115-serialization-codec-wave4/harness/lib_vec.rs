//! Independent VecWriter bincode-fork model for node #115 0x4fb5ce0 (706 B).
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
#[repr(C)]
pub struct VecWriter {
    pub inner: Vec<u8>,
}
impl Writer for VecWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.inner.extend_from_slice(bytes);
        Ok(())
    }
}
pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}
#[repr(C)]
pub struct VecEnc {
    pub config: [u64; 2],
    pub writer: VecWriter,
}
impl Encoder for VecEnc {
    type W = VecWriter;
    #[inline]
    fn writer(&mut self) -> &mut VecWriter {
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
#[inline]
pub fn encode_option_variant<E: Encoder, T>(e: &mut E, opt: &Option<T>) -> Res {
    match opt {
        None => 0u8.encode(e),
        Some(_) => 1u8.encode(e),
    }
}
impl<T: Encode> Encode for Option<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        encode_option_variant(e, self)?;
        if let Some(v) = self {
            v.encode(e)?;
        }
        Ok(())
    }
}
impl<T: Encode> Encode for &T {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
    }
}
