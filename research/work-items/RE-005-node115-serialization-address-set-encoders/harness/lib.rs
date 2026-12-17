//! Independent subset of the bincode-fork encoder model, with a size-counting and a vector writer. The primitive encoders carry no `#[inline]`:
//! rustc then leaves `bytes.len()` unfolded and LLVM emits the target's `cmp $-N; jae` overflow check.
/// Eight variants in 32 bytes, so `Ok(())` is tag 8 as in the target. The variant names are placeholders.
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
/// Configuration words, then the counter at +0x10.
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
/// Collection lengths go through the usize varint here.
#[inline]
pub fn length<E: Encoder>(e: &mut E, n: usize) -> Res {
    varint_usize(e.writer(), n)
}
impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)?;
        self.1.encode(e)?;
        Ok(())
    }
}
/// Output buffer behind two configuration words, the vector at +0x10.
#[repr(C)]
pub struct VecWriter { pub inner: Vec<u8> }
impl Writer for VecWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.inner.reserve(bytes.len());
        let start = self.inner.len();
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.inner.as_mut_ptr().add(start), bytes.len());
            self.inner.set_len(start + bytes.len());
        }
        Ok(())
    }
}
#[repr(C)]
pub struct Buffer { pub config: [u64; 2], pub writer: VecWriter }
impl Encoder for Buffer {
    type W = VecWriter;
    #[inline]
    fn writer(&mut self) -> &mut VecWriter { &mut self.writer }
}

/// Outlined array encoder, as the separately registered callee 0x58221e0.
#[repr(C)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes20<T>(pub [T; 20]);
impl<T: Encode> Encode for Bytes20<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)
    }
}

/// The set encoder of 0x542d5a0.
#[repr(transparent)]
pub struct Set<K>(pub std::collections::BTreeSet<K>);
impl<K: Encode + Ord> Encode for Set<K> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        length(e, self.0.len())?;
        for k in self.0.iter() {
            k.encode(e)?;
        }
        Ok(())
    }
}
/// Encodes two fields in order.
#[repr(C)]
pub struct Record<A, B> {
    pub a: A,
    pub b: B,
}
impl<A: Encode, B: Encode> Encode for Record<A, B> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.a.encode(e)?;
        self.b.encode(e)?;
        Ok(())
    }
}
