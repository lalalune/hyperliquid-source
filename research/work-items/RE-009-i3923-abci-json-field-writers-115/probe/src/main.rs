use serde::{ser::{Error, SerializeStruct}, Serialize, Serializer};
use serde_json::ser::PrettyFormatter;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A value whose writer stays out of line. Only its size and its call matter.
pub struct Far<T, const ID: usize>(T);
impl<T, const ID: usize> Serialize for Far<T, ID> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(&self.0 as *const T as usize) == ID {
            return Err(S::Error::custom("stop"));
        }
        s.serialize_u64(ID as u64)
    }
}

/// A value that picks one of two sequences inside its field entry, as a map-or-deque value does.
/// The choice keeps the entry small enough for thin LTO to import and too large to inline twice.
pub struct Near<T, const ID: usize>(T);
impl<T, const ID: usize> Serialize for Near<T, ID> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let w = self as *const Self as *const usize;
        let (tag, at) = unsafe { (*w, *w.add(1)) };
        if tag == ID {
            s.collect_seq(unsafe { std::slice::from_raw_parts(at as *const Row, tag) })
        } else {
            s.collect_seq(unsafe { std::slice::from_raw_parts(at as *const u64, tag) })
        }
    }
}

/// chrono::NaiveDateTime: packed date, seconds, nanoseconds.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub struct Time { date: i32, secs: u32, frac: u32 }

#[derive(PartialEq, Clone, Copy)]
pub struct Stamp { n: u64, time: Time }
impl Default for Stamp {
    fn default() -> Self {
        Stamp { n: 0, time: Time { date: 0xf6401a, secs: 0, frac: 0 } }
    }
}
impl Serialize for Stamp {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(self.n) == 3 { return Err(S::Error::custom("stop")); }
        s.serialize_u64(self.n)
    }
}

#[derive(Serialize)]
pub struct ExchangeOnly<'a> { exchange: &'a Far<[u64; 40], 1> }

#[derive(Serialize)]
pub struct Guarded<const A: usize, const B: usize> {
    v: Near<[u64; 4], A>,
    m: Near<(std::num::NonZeroU64, u64), B>,
    b: Far<[u64; 5], 2>,
}

/// Writes its first field only when it differs from the default. The check runs once, after the
/// opening brace. Derived forms that also ran it to count the fields gave other bodies.
pub struct Tracker { o: Stamp, t: Near<[u64; 4], 8> }
impl Serialize for Tracker {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("Tracker", 2)?;
        if self.o != Stamp::default() {
            out.serialize_field("o", &self.o)?;
        }
        out.serialize_field("t", &self.t)?;
        out.end()
    }
}

/// The guarded record whose fields lie in another order: 32 bytes, 16 bytes, then 40.
#[derive(Serialize)]
pub struct Guarded2 {
    v: Near<[u64; 4], 4>,
    m: Near<[u64; 5], 6>,
    b: Far<[u64; 2], 7>,
}

/// A sequence of 48-byte elements, then a non-null pointer that carries the option tag.
#[repr(C)]
pub struct Rows { cap: usize, ptr: *const [u64; 6], len: usize, rest: [u64; 3], table: std::ptr::NonNull<u8> }
pub struct Row([u64; 6]);
impl Serialize for Row {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}
impl Serialize for Rows {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(unsafe { std::slice::from_raw_parts(self.ptr as *const Row, self.len) })
    }
}

#[derive(Serialize)]
pub struct Opts {
    #[serde(skip_serializing_if = "Option::is_none")]
    e: Option<Near<u64, 9>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    er: Option<Rows>,
}

#[repr(C)]
/// The same sequence with one user only, so its entry is written in place.
pub struct Own { cap: usize, ptr: *const [u64; 6], len: usize, rest: [u64; 3], table: *const u8, tail: u64 }
impl Own { fn absent(&self) -> bool { self.table.is_null() } }
impl<'a> IntoIterator for &'a Own {
    type Item = &'a Row;
    type IntoIter = std::slice::Iter<'a, Row>;
    fn into_iter(self) -> Self::IntoIter {
        unsafe { std::slice::from_raw_parts(self.ptr as *const Row, self.len) }.iter()
    }
}
impl Serialize for Own {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { each(s, self) }
}
/// Stands in for Serializer::collect_seq, which takes the serializer first.
#[inline(never)]
fn each<S: Serializer>(s: S, v: &Own) -> Result<S::Ok, S::Error> { s.collect_seq(v) }

#[derive(Serialize)]
#[repr(C)]
pub struct OptsIn {
    #[serde(skip_serializing_if = "Option::is_none")]
    e: Option<Near<u64, 9>>,
    #[serde(skip_serializing_if = "Own::absent")]
    er: Own,
}

/// Second users of the entries above, so each stays a function of its own.
#[derive(Serialize)]
pub struct Again {
    v: Near<[u64; 4], 4>,
    m: Near<(std::num::NonZeroU64, u64), 5>,
    t: Near<[u64; 4], 8>,
    e: Option<Near<u64, 9>>,
    er: Option<Rows>,
    g: Near<[u64; 5], 6>,
}

#[inline(never)]
fn write<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let mut s = serde_json::Serializer::with_formatter(&mut out, PrettyFormatter::new());
    let ok = v.serialize(&mut s).is_ok();
    black_box(ok);
    out
}

/// Other element sizes keep RawVec::reserve generic over its layout arguments.
#[inline(never)]
fn pin(a: &mut Vec<u8>, b: &mut Vec<u64>, c: &mut Vec<[u32; 3]>, n: usize) {
    a.reserve(n);
    b.reserve(n);
    c.reserve(n + 1);
}

macro_rules! run { ($($t:ty),+) => { $({
    black_box(<$t as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>> as usize);
    let v = black_box(std::ptr::null::<$t>());
    if !v.is_null() { black_box(write(unsafe { &*v })); black_box(write(&[unsafe { &*v }])); }
})+ } }

fn main() {
    pin(black_box(&mut Vec::new()), black_box(&mut Vec::new()), black_box(&mut Vec::new()), black_box(3));
    run!(ExchangeOnly, Guarded<4, 5>, Guarded2, OptsIn, Again, Tracker, Opts);
}
