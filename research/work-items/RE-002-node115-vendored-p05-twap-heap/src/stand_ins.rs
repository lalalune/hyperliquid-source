//! Field types.
//!
//! `Time`, `Hash`, `Duration` and `New` follow the code of #115. The others
//! only have the size, niche and drop glue of the real type. Their `READER`
//! parameter is the #115 address of the reader that the field calls; replay
//! requires that each call goes there.
use serde::{de::{Error, Visitor}, Deserialize, Deserializer};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{Display, Formatter, Result as Printed};
use std::{hint::black_box, marker::PhantomData, mem::{ManuallyDrop, MaybeUninit}, num::*};

#[inline(never)]
fn unknown<T>() -> T {
    let mut value = MaybeUninit::uninit();
    black_box(value.as_mut_ptr());
    unsafe { value.assume_init() }
}

/// A newtype with a derived reader.
#[derive(Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct New<T>(pub T);

/// A newtype whose reader stays a function of its own.
pub struct Wrap<T, const READER: u32>(pub T);
impl<'de, T: Deserialize<'de>, const READER: u32> Deserialize<'de> for Wrap<T, READER> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { T::deserialize(d).map(Wrap) }
}
impl<T: Default, const READER: u32> Default for Wrap<T, READER> { fn default() -> Self { Wrap(T::default()) } }

/// Layout of chrono's NaiveDateTime. The default is 1970-01-01T00:00:00.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { date: NonZeroI32, seconds: u32, nanoseconds: u32 }
impl Default for DateTime {
    fn default() -> Self { DateTime { date: NonZeroI32::new(0xf6401a).unwrap(), seconds: 0, nanoseconds: 0 } }
}
struct DateTimeVisitor;
impl Visitor<'_> for DateTimeVisitor {
    type Value = DateTime;
    fn expecting(&self, f: &mut Formatter) -> Printed { f.write_str("a formatted date and time string") }
    #[inline(always)]
    fn visit_str<E: Error>(self, s: &str) -> Result<DateTime, E> { parse_time(s).map_err(E::custom) }
}
#[inline(never)]
fn parse_time(s: &str) -> Result<DateTime, u8> { black_box(s); black_box(Ok(DateTime::default())) }
impl<'de> Deserialize<'de> for DateTime {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_str(DateTimeVisitor) }
}
#[derive(Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub DateTime);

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
#[derive(PartialEq, Eq, PartialOrd, Ord)]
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
/// A tree whose drop function is not inlined.
pub struct Tree(ManuallyDrop<BTreeMap<u64, u64>>);
impl Drop for Tree {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
impl Default for Tree { fn default() -> Self { Tree(ManuallyDrop::new(BTreeMap::new())) } }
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
