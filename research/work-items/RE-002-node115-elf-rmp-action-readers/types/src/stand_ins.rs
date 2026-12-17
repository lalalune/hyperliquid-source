//! Field types.
//!
//! `Time`, `Hash`, `Duration` and `New` follow the code of #115. The others
//! only have the size, niche and drop glue of the real type. Their `READER`
//! parameter is the #115 address of the reader that the field calls: of the
//! MessagePack reader in `message`, and of the JSON reader in `list`.
use serde::{de::{Error, Visitor}, Deserialize, Deserializer};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{Display, Formatter, Result as Printed};
use std::{hint::black_box, marker::PhantomData, mem::{ManuallyDrop, MaybeUninit}, num::*};

macro_rules! bulk { ($x:expr; $($n:literal)*; $r:expr) => { $(black_box((&$x, $r, $n));)* } }

#[inline(never)]
fn unknown<T>() -> T {
    let mut value = MaybeUninit::uninit();
    black_box(value.as_mut_ptr());
    unsafe { value.assume_init() }
}

/// A newtype with a derived reader.
#[derive(Deserialize, Default)]
pub struct New<T>(pub T);

/// States the reader that #115 calls for this field.
pub struct Wrap<T, const READER: u32>(pub T);
impl<'de, T: Deserialize<'de>, const READER: u32> Deserialize<'de> for Wrap<T, READER> {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { T::deserialize(d).map(Wrap) }
}
impl<T: Default, const READER: u32> Default for Wrap<T, READER> { fn default() -> Self { Wrap(T::default()) } }

#[derive(Deserialize, Clone, Copy, Default)]
pub struct Time(pub chrono::NaiveDateTime);

/// The same inside another newtype of that name.
mod outer {
    #[derive(serde::Deserialize, Clone, Copy, Default)]
    pub struct Time(pub super::Time);
}
pub use outer::Time as NestedTime;

/// A number of seconds: finite and not negative.
#[derive(Default)]
pub struct Duration(pub f64);
impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let seconds = f64::deserialize(d)?;
        if seconds.is_finite() && seconds >= 0.0 { Ok(Duration(seconds)) } else { Err(D::Error::custom("invalid Duration")) }
    }
}

/// Bytes given as hexadecimal text, in the way of the public impl-serde crate.
pub enum ExpectedLen<'a> { Exact(&'a mut [u8]), Between(usize, &'a mut [u8]) }
impl Display for ExpectedLen<'_> {
    fn fmt(&self, f: &mut Formatter) -> Printed {
        match self {
            ExpectedLen::Exact(v) => write!(f, "{} bytes", v.len()),
            ExpectedLen::Between(min, v) => write!(f, "between ({}; {}] bytes", min, v.len()),
        }
    }
}
struct HexVisitor<'a> { len: ExpectedLen<'a> }
impl Visitor<'_> for HexVisitor<'_> {
    type Value = usize;
    fn expecting(&self, f: &mut Formatter) -> Printed {
        write!(f, "a (both 0x-prefixed or not) hex string with {}", self.len)
    }
    fn visit_str<E: Error>(self, text: &str) -> Result<usize, E> {
        let (digits, stripped) = text.strip_prefix("0x").map_or((text, false), |v| (v, true));
        let valid = match self.len {
            ExpectedLen::Exact(ref v) => digits.len() == 2 * v.len(),
            ExpectedLen::Between(min, ref v) => digits.len() <= 2 * v.len() && digits.len() > 2 * min,
        };
        if !valid { return Err(E::invalid_length(digits.len(), &self)); }
        let (ExpectedLen::Exact(bytes) | ExpectedLen::Between(_, bytes)) = self.len;
        from_hex(digits, bytes, stripped).map_err(E::custom)
    }
    fn visit_string<E: Error>(self, text: String) -> Result<usize, E> { self.visit_str(&text) }
}
#[inline(never)]
fn from_hex(digits: &str, bytes: &mut [u8], stripped: bool) -> Result<usize, &'static str> {
    black_box((digits, bytes, stripped));
    black_box(Ok(1))
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for Hash<N> { fn default() -> Self { Hash([0; N]) } }
impl<'de, const N: usize> Deserialize<'de> for Hash<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0u8; N];
        d.deserialize_str(HexVisitor { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(Hash(bytes))
    }
}

/// A field read by the function at `READER`, with the layout of `T`.
#[derive(Default)]
pub struct Read<T, const READER: u32>(pub T);
struct ReadVisitor<T, const READER: u32>(PhantomData<T>);
#[inline(never)]
fn value<T, const READER: u32>(x: u64) -> Result<T, u8> { black_box((x, READER)); unknown() }
impl<T, const READER: u32> Visitor<'_> for ReadVisitor<T, READER> {
    type Value = Read<T, READER>;
    fn expecting(&self, f: &mut Formatter) -> Printed { f.write_str("x") }
    fn visit_u64<E: Error>(self, x: u64) -> Result<Read<T, READER>, E> {
        value::<T, READER>(x).map(Read).map_err(E::custom)
    }
    fn visit_str<E: Error>(self, x: &str) -> Result<Read<T, READER>, E> {
        value::<T, READER>(x.len() as u64).map(Read).map_err(E::custom)
    }
}
impl<'de, T, const READER: u32> Deserialize<'de> for Read<T, READER> {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_any(ReadVisitor(PhantomData)) }
}

/// N bytes with a drop function of their own.
pub struct Dropped<const N: usize>(pub [u8; N]);
impl<const N: usize> Drop for Dropped<N> {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
/// A tree whose drop function may panic and is too long to be inlined. It is generic, so that
/// the using crate has its own copy.
pub struct GenericTree<T>(ManuallyDrop<BTreeMap<u64, T>>);
impl<T> Drop for GenericTree<T> {
    fn drop(&mut self) {
        black_box(unknown::<u64> as fn() -> u64)();
        bulk!(self; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40; 0);
    }
}
impl<T> Default for GenericTree<T> { fn default() -> Self { GenericTree(ManuallyDrop::new(BTreeMap::new())) } }
pub type Tree = GenericTree<u64>;
/// The 64-entry map of the small-map packet: a ring of pairs `T` or a tree.
pub enum TreeMap<T> { Small(VecDeque<T>), Large(Tree) }
impl<T> Default for TreeMap<T> { fn default() -> Self { TreeMap::Small(VecDeque::new()) } }
/// The same with an inlined tree drop.
pub struct InlineMap<T>(pub small_map::SmallMap<u8, T>);
impl<T> Default for InlineMap<T> { fn default() -> Self { InlineMap(small_map::SmallMap::Small(VecDeque::new())) } }
/// The same with one opaque drop function.
pub struct DroppedMap(ManuallyDrop<small_map::SmallMap<u64, u64>>);
impl Drop for DroppedMap {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
impl Default for DroppedMap {
    fn default() -> Self { DroppedMap(ManuallyDrop::new(small_map::SmallMap::Small(VecDeque::new()))) }
}

pub struct NonZeroValue(pub NonZeroU64);
impl Default for NonZeroValue { fn default() -> Self { NonZeroValue(one()) } }
pub fn one() -> NonZeroU64 { NonZeroU64::MIN }

/// The only value of a nested tag, whose other values serve the outer enum.
#[repr(u64)]
pub enum Tag { First = 0 }
/// Contents of a variant that is not read here but has to be dropped.
pub type Owned<const N: usize> = (String, u64, Vec<String>, [u32; N], BTreeMap<u64, String>);

/// A newtype whose reader is the function at `READER`, called through `deserialize_newtype_struct`.
/// The body is a stand-in that is too large to be inlined.
#[derive(Default)]
pub struct Quantity<T, const READER: u32>(pub T);
struct QuantityVisitor<T, const READER: u32>(PhantomData<T>);
impl<'de, T, const READER: u32> Visitor<'de> for QuantityVisitor<T, READER> {
    type Value = Quantity<T, READER>;
    fn expecting(&self, f: &mut Formatter) -> Printed { f.write_str("x") }
    #[inline]
    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        bulk!(d; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40; READER);
        let x: u64 = Deserialize::deserialize(d)?;
        bulk!(x; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40; READER);
        value::<T, READER>(x).map(Quantity).map_err(D::Error::custom)
    }
}
impl<'de, T: Unit, const READER: u32> Deserialize<'de> for Quantity<T, READER> {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_newtype_struct(T::NAME, QuantityVisitor(PhantomData)) }
}
pub trait Unit { const NAME: &'static str; }
macro_rules! units { ($($name:ident: $of:ty = $zero:expr;)*) => { $(
    pub struct $name(pub $of);
    impl Unit for $name { const NAME: &'static str = stringify!($name); }
    impl Default for $name { fn default() -> Self { $name($zero) } }
)* } }
units! {
    Wei: u64 = 0; Ntl: u64 = 0; UsdcNtl: u64 = 0; Sz: u64 = 0;
    Ntli: i64 = 0; UsdcNtli: i64 = 0; Szi: i64 = 0;
    Px: NonZeroU64 = NonZeroU64::MIN; UsdcPx: NonZeroU64 = NonZeroU64::MIN;
}

/// The same for a container: lists, maps and bytes are told apart.
struct ItemsVisitor<T, const READER: u32>(PhantomData<T>);
impl<'de, T, const READER: u32> Visitor<'de> for ItemsVisitor<T, READER> {
    type Value = T;
    fn expecting(&self, f: &mut Formatter) -> Printed { f.write_str("x") }
    fn visit_bytes<E: Error>(self, x: &[u8]) -> Result<T, E> { value::<T, READER>(x.len() as u64).map_err(E::custom) }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut x: A) -> Result<T, A::Error> {
        while let Some(n) = x.next_element::<Again<T, READER>>()? { black_box(n.0); }
        value::<T, READER>(0).map_err(A::Error::custom)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut x: A) -> Result<T, A::Error> {
        while let Some(n) = x.next_entry::<u64, u64>()? { black_box(n); }
        value::<T, READER>(0).map_err(A::Error::custom)
    }
}

/// The other caller of a container reader. It keeps the argument that allows bytes alive.
struct Again<T, const READER: u32>(T);
impl<'de, T, const READER: u32> Deserialize<'de> for Again<T, READER> {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_any(ItemsVisitor::<T, READER>(PhantomData)).map(Again) }
}

/// A map read by the function at `READER`: any form of input if it is text, else a list of pairs.
#[derive(Default)]
pub struct Map<T, const READER: u32>(pub T);
impl<'de, T, const READER: u32> Deserialize<'de> for Map<T, READER> {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() { d.deserialize_any(ItemsVisitor::<Self, READER>(PhantomData)) } else { d.deserialize_seq(ItemsVisitor::<Self, READER>(PhantomData)) }
    }
}
/// A list read by the function at `READER`.
#[derive(Default)]
pub struct List<T, const READER: u32>(pub T);
impl<'de, T, const READER: u32> Deserialize<'de> for List<T, READER> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_seq(ItemsVisitor::<Self, READER>(PhantomData)) }
}

/// N bytes of plain data, aligned to a word.
#[repr(align(8))]
pub struct Blob<const N: usize>([u8; N]);
impl<'de, const N: usize> Deserialize<'de> for Blob<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        bulk!(0; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40; 0);
        u64::deserialize(d).map(|_| unknown())
    }
}
/// The same with a drop function of its own.
#[derive(Deserialize)]
pub struct DBlob<const N: usize>(Blob<N>);
impl<const N: usize> Drop for DBlob<N> {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
/// `Dropped` with the alignment of a word.
pub struct DWords<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for DWords<N> {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
