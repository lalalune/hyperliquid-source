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

/// Byte order argument of the second crate copy's varint functions.
#[derive(Clone, Copy)]
pub enum Endian { Little, Big }
/// Stand-in for the separately registered callee 0x2935e30; only its call interface is modelled.
#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    if v < 251 { return w.write(&[v as u8]); }
    w.write(&[253])?;
    match order { Endian::Big => w.write(&v.to_be_bytes()), Endian::Little => w.write(&v.to_le_bytes()) }
}
#[inline]
pub fn length_ordered<E: Encoder>(e: &mut E, n: usize) -> Res { varint_u64_ordered(e.writer(), Endian::Little, n as u64) }

/// Size counter behind a reference, the third writer form in the target.
#[repr(C)]
pub struct RefSizer<'a> {
    pub config: [u64; 2],
    pub writer: &'a mut SizeWriter,
}
impl Encoder for RefSizer<'_> {
    type W = SizeWriter;
    #[inline]
    fn writer(&mut self) -> &mut SizeWriter {
        self.writer
    }
}
impl<T: Encode> Encode for &T {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        (**self).encode(e)
    }
}

/// Outlined array encoder, as the separately registered callees 0x58221e0, 0x58223a0 and 0x2787fd0.
#[repr(C)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes20<T>(pub [T; 20]);
impl<T: Encode> Encode for Bytes20<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)
    }
}
/// Stand-in for the registered limb encoders 0x58223d0, 0x58222e0 and 0x2788050; only their call interface is modelled.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Limbs<T>(pub [T; 4]);
impl<T> Encode for Limbs<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        core::hint::black_box(&self.0);
        core::hint::black_box(e as *mut E);
        varint_u64(e.writer(), core::hint::black_box(1))
    }
}
/// Encodes three fields in order.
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

macro_rules! tree {
    ($(#[$doc:meta])* $name:ident, $length:ident) => {
        $(#[$doc])*
        #[repr(transparent)]
        pub struct $name<K, V>(pub std::collections::BTreeMap<K, V>);
        impl<K: Encode + Ord, V: Encode> Encode for $name<K, V> {
            fn encode<E: Encoder>(&self, e: &mut E) -> Res {
                $length(e, self.0.len())?;
                for (k, v) in self.0.iter() {
                    k.encode(e)?;
                    v.encode(e)?;
                }
                Ok(())
            }
        }
    };
}
tree!(/** The map encoder of the 0x51ff060 group. */ Tree, length);
tree!(/** The map encoder of the 0x2455520 group: the length varint takes a byte order. */ OrderedTree, length_ordered);
