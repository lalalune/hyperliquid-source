//! Serde behaviour of the Ethereum primitive types: fixed byte arrays, fixed-width integers, shared byte
//! buffers and the quantity adaptors. Written for this reconstruction; only the decoding half is present.
use serde::de::{self, Deserialize, Deserializer, SeqAccess, Unexpected, Visitor};
use std::fmt;
use std::sync::atomic::AtomicPtr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);
pub type B64 = FixedBytes<8>;
pub type B256 = FixedBytes<32>;

fn nibble(c: u8) -> Option<u8> {
    match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10), b'A'..=b'F' => Some(c - b'A' + 10), _ => None }
}
fn hex_into(v: &str, out: &mut [u8]) -> Result<(), &'static str> {
    let v = v.strip_prefix("0x").unwrap_or(v).as_bytes();
    if v.len() != out.len() * 2 { return Err("invalid string length"); }
    for (o, p) in out.iter_mut().zip(v.chunks_exact(2)) {
        *o = nibble(p[0]).zip(nibble(p[1])).map(|(a, b)| a << 4 | b).ok_or("invalid character")?;
    }
    Ok(())
}
impl<'de, const N: usize> Deserialize<'de> for FixedBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FixedVisitor<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for FixedVisitor<N> {
            type Value = FixedBytes<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{} bytes, represented as a hex string of length {}, an array of u8, or raw bytes", N, N * 2)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                <[u8; N]>::try_from(v).map(FixedBytes).map_err(de::Error::custom)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; N];
                bytes.iter_mut().enumerate().try_for_each(|(i, b)| {
                    *b = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
                    Ok(())
                })?;
                if let Ok(Some(_)) = seq.next_element::<u8>() { return Err(de::Error::invalid_length(N + 1, &self)); }
                Ok(FixedBytes(bytes))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let mut b = [0; N];
                hex_into(v, &mut b).map_err(de::Error::custom)?;
                Ok(FixedBytes(b))
            }
        }
        if deserializer.is_human_readable() { deserializer.deserialize_any(FixedVisitor::<N>) } else { deserializer.deserialize_bytes(FixedVisitor::<N>) }
    }
}
macro_rules! wrap_fixed { ($($n:ident $len:literal)*) => { $(
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct $n(pub FixedBytes<$len>);
    impl<'de> Deserialize<'de> for $n {
        #[inline]
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { Deserialize::deserialize(d).map(Self) }
    } )* } }
wrap_fixed! { Address 20 Bloom 256 }

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct Uint<const BITS: usize, const LIMBS: usize>(pub [u64; LIMBS]);
impl<const BITS: usize, const LIMBS: usize> Default for Uint<BITS, LIMBS> { fn default() -> Self { Uint([0; LIMBS]) } }
impl<const BITS: usize, const LIMBS: usize> Ord for Uint<BITS, LIMBS> { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.0.iter().rev().cmp(o.0.iter().rev()) } }
impl<const BITS: usize, const LIMBS: usize> PartialOrd for Uint<BITS, LIMBS> { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
pub type U64 = Uint<64, 1>;
pub type U128 = Uint<128, 2>;
pub type U256 = Uint<256, 4>;
impl<const BITS: usize, const LIMBS: usize> Uint<BITS, LIMBS> {
    pub const BYTES: usize = BITS.div_ceil(8);
    pub const fn try_from_be_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > Self::BYTES { return None; }
        let mut limbs = [0; LIMBS];
        if Self::BYTES % 8 == 0 && bytes.len() == Self::BYTES {
            let end = bytes.as_ptr_range().end;
            let mut i = 0;
            while i < LIMBS {
                limbs[i] = u64::from_be_bytes(unsafe { *end.sub((i + 1) * 8).cast::<[u8; 8]>() });
                i += 1;
            }
            return Some(Self(limbs));
        }
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[bytes.len() - 1 - i] as u64;
            limbs[i / 8] |= b << (8 * (i % 8));
            i += 1;
        }
        Some(Self(limbs))
    }
}
struct ByteVisitor<const BITS: usize, const LIMBS: usize>;
impl<const BITS: usize, const LIMBS: usize> Visitor<'_> for ByteVisitor<BITS, LIMBS> {
    type Value = Uint<BITS, LIMBS>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{BITS} bits of binary data in big endian order") }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        if v.len() != Uint::<BITS, LIMBS>::BYTES { return Err(E::invalid_length(v.len(), &self)); }
        Uint::try_from_be_slice(v).ok_or_else(|| E::invalid_value(Unexpected::Bytes(v), &self))
    }
}
struct HrVisitor<const BITS: usize, const LIMBS: usize>;
impl<const BITS: usize, const LIMBS: usize> Visitor<'_> for HrVisitor<BITS, LIMBS> {
    type Value = Uint<BITS, LIMBS>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a {} byte hex string", BITS.div_ceil(8)) }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        let mut l = [0; LIMBS]; l[0] = v; Ok(Uint(l))
    }
}
impl<'de, const BITS: usize, const LIMBS: usize> Deserialize<'de> for Uint<BITS, LIMBS> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() { d.deserialize_any(HrVisitor) } else { d.deserialize_bytes(ByteVisitor) }
    }
}

/// Reference-counted byte buffer with a per-source function table.
pub struct Vtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub into_vec: unsafe fn(&mut AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub into_mut: unsafe fn(&mut AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
pub struct Bytes { vtable: &'static Vtable, ptr: *const u8, len: usize, data: AtomicPtr<()> }
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }
}
static OWNED: Vtable = Vtable { clone: owned_clone, into_vec: owned_vec, into_mut: owned_vec, is_unique: owned_unique, drop: owned_drop };
unsafe fn owned_vec(_: &mut AtomicPtr<()>, p: *const u8, n: usize) -> Vec<u8> { Box::from_raw(std::ptr::slice_from_raw_parts_mut(p as *mut u8, n)).into_vec() }
unsafe fn owned_unique(_: &AtomicPtr<()>) -> bool { true }
unsafe fn owned_clone(_: &AtomicPtr<()>, p: *const u8, n: usize) -> Bytes { std::slice::from_raw_parts(p, n).to_vec().into() }
unsafe fn owned_drop(_: &mut AtomicPtr<()>, p: *const u8, n: usize) { drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(p as *mut u8, n))) }
impl From<Vec<u8>> for Bytes {
    fn from(v: Vec<u8>) -> Self {
        let v = v.into_boxed_slice(); let len = v.len(); let b = Box::into_raw(v);
        Bytes { vtable: &OWNED, ptr: b as *const u8, len, data: AtomicPtr::new(b as *mut ()) }
    }
}
impl Bytes { fn bytes(&self) -> &[u8] { unsafe { std::slice::from_raw_parts(self.ptr, self.len) } } }
impl PartialEq for Bytes { fn eq(&self, o: &Self) -> bool { self.bytes() == o.bytes() } }
impl Eq for Bytes {}
impl PartialOrd for Bytes { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for Bytes { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.bytes().cmp(o.bytes()) } }
pub struct BytesVisitor;
impl<'de> Visitor<'de> for BytesVisitor {
    type Value = Bytes;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a variable number of bytes represented as a hex string, an array of u8, or raw bytes")
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> { Ok(Bytes::from(v.to_vec())) }
    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> { Ok(Bytes::from(v)) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(b) = seq.next_element()? { bytes.push(b); }
        Ok(Bytes::from(bytes))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        let mut b = vec![0; v.strip_prefix("0x").unwrap_or(v).len() / 2];
        hex_into(v, &mut b).map_err(|_| de::Error::invalid_value(Unexpected::Str(v), &self))?;
        Ok(b.into())
    }
}
impl<'de> Deserialize<'de> for Bytes {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() { d.deserialize_any(BytesVisitor) } else { d.deserialize_byte_buf(BytesVisitor) }
    }
}

/// Native integers carried as fixed-width big-endian quantities.
pub trait Quantity: Sized { type Wide; fn narrow(w: Self::Wide) -> Self; }
impl Quantity for u64 { type Wide = U64; fn narrow(w: U64) -> u64 { w.0[0] } }
impl Quantity for u128 { type Wide = U128; fn narrow(w: U128) -> u128 { (w.0[1] as u128) << 64 | w.0[0] as u128 } }
impl Quantity for u8 { type Wide = Uint<8, 1>; fn narrow(w: Uint<8, 1>) -> u8 { w.0[0] as u8 } }
pub mod quantity {
    use super::*;
    pub fn deserialize<'de, T: Quantity<Wide: Deserialize<'de>>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> { T::Wide::deserialize(d).map(T::narrow) }
    pub mod opt {
        use super::*;
        pub fn deserialize<'de, T: Quantity<Wide: Deserialize<'de>>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
            Ok(Option::<T::Wide>::deserialize(d)?.map(T::narrow))
        }
    }
}
/// `null` reads as the default value.
pub fn null_as_default<'de, T: Deserialize<'de> + Default, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> { Option::<T>::deserialize(d).map(Option::unwrap_or_default) }
