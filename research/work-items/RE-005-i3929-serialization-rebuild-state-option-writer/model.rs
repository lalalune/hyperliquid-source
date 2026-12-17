//! Independent size-counting subset of the bincode-fork encoder model for four node #115 FDEs:
//! 0x2a01180 (three 0x810-byte chunk records), 0x24e82a0 (VecDeque<(Address, Signature)>),
//! 0x542c500 (Record<usize, BTreeSet<[u8; 20]>>), and 0x4e09dd0 (nine-field state record).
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
pub enum Endian { Little, Big }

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

#[inline(never)]
pub fn varint_usize<W: Writer>(w: &mut W, v: usize) -> Res {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as usize { w.write(&[251])?; w.write(&(v as u16).to_le_bytes()) }
    else if v <= u32::MAX as usize { w.write(&[252])?; w.write(&(v as u32).to_le_bytes()) }
    else { w.write(&[253])?; w.write(&(v as u64).to_le_bytes()) }
}

#[inline(never)]
pub fn varint_u64<W: Writer>(w: &mut W, v: u64) -> Res {
    if v < 251 { w.write(&[v as u8]) }
    else if v <= u16::MAX as u64 { w.write(&[251])?; w.write(&(v as u16).to_le_bytes()) }
    else if v <= u32::MAX as u64 { w.write(&[252])?; w.write(&(v as u32).to_le_bytes()) }
    else { w.write(&[253])?; w.write(&v.to_le_bytes()) }
}

#[inline(never)]
pub fn varint_u64_ordered<W: Writer>(w: &mut W, order: Endian, v: u64) -> Res {
    if v < 251 { return w.write(&[v as u8]); }
    w.write(&[253])?;
    match order { Endian::Big => w.write(&v.to_be_bytes()), Endian::Little => w.write(&v.to_le_bytes()) }
}

#[inline]
pub fn length<E: Encoder>(e: &mut E, n: usize) -> Res { varint_usize(e.writer(), n) }

#[inline]
pub fn length_ordered<E: Encoder>(e: &mut E, n: usize) -> Res { varint_u64_ordered(e.writer(), Endian::Little, n as u64) }

impl Encode for u8 {
    const IS_U8: bool = true;
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { e.writer().write(&[*self]) }
}
impl Encode for usize {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_usize(e.writer(), *self) }
}
impl Encode for u64 {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { varint_u64_ordered(e.writer(), Endian::Little, *self) }
}
impl<T: Encode> Encode for &T {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { (**self).encode(e) }
}
impl<T: Encode, const N: usize> Encode for [T; N] {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        if T::IS_U8 {
            let bytes: &[u8] = unsafe { core::slice::from_raw_parts(self.as_ptr().cast(), N) };
            e.writer().write(bytes)
        } else {
            for item in self { item.encode(e)?; }
            Ok(())
        }
    }
}
impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.0.encode(e)?; self.1.encode(e)?; Ok(()) }
}

/// Stand-in for the registered limb encoder 0x2788050; only its call interface is modelled.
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
#[repr(C)]
pub struct Fields<A, B, C> { pub r: A, pub s: B, pub v: C }
impl<A: Encode, B: Encode, C: Encode> Encode for Fields<A, B, C> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.r.encode(e)?; self.s.encode(e)?; self.v.encode(e)?; Ok(())
    }
}

#[repr(transparent)]
pub struct Set<K>(pub std::collections::BTreeSet<K>);
impl<K: Encode + Ord> Encode for Set<K> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        length(e, self.0.len())?;
        for k in self.0.iter() { k.encode(e)?; }
        Ok(())
    }
}
#[repr(C)]
pub struct Record<A, B> { pub a: A, pub b: B }
impl<A: Encode, B: Encode> Encode for Record<A, B> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res { self.a.encode(e)?; self.b.encode(e)?; Ok(()) }
}
pub struct MyVec<T>(pub Vec<T>);
impl<T: Encode> Encode for MyVec<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        length(e, self.0.len())?;
        for item in &self.0 { item.encode(e)?; }
        Ok(())
    }
}
#[repr(C)]
pub struct Tail<S> { pub set_a: S, pub set_b: S, pub num_b: usize, pub flag: u8 }
impl<S: Encode> Encode for Tail<S> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.set_a.encode(e)?; self.set_b.encode(e)?; self.num_b.encode(e)?; self.flag.encode(e)?; Ok(())
    }
}
pub struct DequePeek<T>(pub std::collections::VecDeque<T>);
impl<T: Encode> Encode for DequePeek<T> {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        length_ordered(e, self.0.len())?;
        for item in self.0.iter().peekable() { item.encode(e)?; }
        Ok(())
    }
}

// Independent Vec-backed implementation, no target bytes.
pub struct VecWriter { pub bytes: Vec<u8> }
impl Writer for VecWriter {
 #[inline] fn write(&mut self, bytes: &[u8]) -> Res {
  self.bytes.reserve(bytes.len());
  unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.bytes.as_mut_ptr().add(self.bytes.len()), bytes.len()); self.bytes.set_len(self.bytes.len()+bytes.len()); }
  Ok(())
 }
}
#[repr(C)] pub struct VecEncoder { pub config: [u64;2], pub writer: VecWriter }
impl Encoder for VecEncoder { type W=VecWriter; #[inline] fn writer(&mut self)->&mut VecWriter { &mut self.writer } }
