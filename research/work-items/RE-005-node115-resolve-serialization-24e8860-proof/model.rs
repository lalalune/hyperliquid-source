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
pub fn varint_u64<W: Writer>(w: &mut W, v: u64) -> Res {
    if v < 251 {
        w.write(&[v as u8])
    } else if v <= u16::MAX as u64 {
        w.write(&[251])?;
        w.write(&(v as u16).to_le_bytes())
    } else if v <= u32::MAX as u64 {
        w.write(&[252])?;
        w.write(&(v as u32).to_le_bytes())
    } else {
        w.write(&[253])?;
        w.write(&v.to_le_bytes())
    }
}

#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    macro_rules! wide {
        ($tag:expr, $word:expr) => {{
            w.write(&[$tag])?;
            match order {
                Endian::Little => w.write(&$word.to_le_bytes()),
                Endian::Big => w.write(&$word.to_be_bytes()),
            }
        }};
    }
    if v < 251 {
        w.write(&[v as u8])
    } else if v <= u16::MAX as u64 {
        wide!(251, (v as u16))
    } else if v <= u32::MAX as u64 {
        wide!(252, (v as u32))
    } else {
        wide!(253, v)
    }
}

#[inline]
pub fn length_ordered<E: Encoder>(e: &mut E, n: usize) -> Res {
    varint_u64_ordered(e.writer(), Endian::Little, n as u64)
}

impl Encode for u8 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        e.writer().write(&[*self])
    }
}
impl Encode for u64 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        varint_u64_ordered(e.writer(), Endian::Little, *self)
    }
}
impl<T: Encode> Encode for &T {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
    }
}
impl<T: Encode + 'static, const N: usize> Encode for [T; N] {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if std::any::TypeId::of::<T>() == std::any::TypeId::of::<u8>() {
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
impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)?;
        self.1.encode(e)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limbs<T>(pub [T; 4]);
impl<T: Encode> Encode for Limbs<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        for word in &self.0 {
            word.encode(e)?;
        }
        Ok(())
    }
}
#[repr(C)]
pub struct Fields<A, B, C> {
    pub r: A,
    pub s: B,
    pub v: C,
}
impl<A: Encode, B: Encode, C: Encode> Encode for Fields<A, B, C> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.r.encode(e)?;
        self.s.encode(e)?;
        self.v.encode(e)?;
        Ok(())
    }
}
/// Output buffer behind two configuration words, the vector at +0x10.
#[repr(C)]
pub struct VecWriter {
    pub inner: Vec<u8>,
}
impl Writer for VecWriter {
    /// An empty slice skips the copy; the length is read again after it.
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.inner.reserve(bytes.len());
        if !bytes.is_empty() {
            let start = self.inner.len();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.inner.as_mut_ptr().add(start),
                    bytes.len(),
                )
            };
        }
        let start = self.inner.len();
        unsafe { self.inner.set_len(start + bytes.len()) };
        Ok(())
    }
}
#[repr(C)]
pub struct Buffer {
    pub config: [u64; 2],
    pub writer: VecWriter,
}
impl Encoder for Buffer {
    type W = VecWriter;
    #[inline]
    fn writer(&mut self) -> &mut VecWriter {
        &mut self.writer
    }
}
pub enum Rows<Q, T> {
    Queue(Q),
    Tree(T),
}
