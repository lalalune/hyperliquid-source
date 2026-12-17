//! Bincode-fork encoder model (varints without a byte-order argument, Vec<u8> writer) for node 115 0x5820410.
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
impl Encode for u32 { fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_u32(e.writer(), *self) } }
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
impl<T: Encode + ?Sized> Encode for Box<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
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
#[repr(transparent)]
pub struct OutHash32(pub [u8; 32]);
impl Encode for OutHash32 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        core::hint::black_box(&self.0);
        e.writer().write(&self.0)
    }
}
#[repr(C)]
pub struct Head {
    pub h: OutHash32,
    pub n: usize,
}
impl Encode for Head {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.n.encode(e)?;
        self.h.encode(e)?;
        Ok(())
    }
}
pub fn varint_u32<W: Writer>(w: &mut W, v: u32) -> Res {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as u32 { w.write(&[251])?; w.write(&(v as u16).to_le_bytes()) }
    else { w.write(&[252])?; w.write(&v.to_le_bytes()) }
}
pub struct VecWriter { pub inner: Vec<u8> }
impl Writer for VecWriter {
    fn write(&mut self, bytes: &[u8]) -> Res { self.inner.extend_from_slice(bytes); Ok(()) }
}
#[repr(C)]
pub struct Vecer { pub config: [u64; 2], pub writer: VecWriter }
impl Encoder for Vecer {
    type W = VecWriter;
    #[inline]
    fn writer(&mut self) -> &mut VecWriter { &mut self.writer }
}
#[inline(never)]
pub fn reserve_users(a: &mut Vec<u64>, b: &mut Vec<u32>, n: usize) { a.reserve(n); b.reserve(n + 1); }
