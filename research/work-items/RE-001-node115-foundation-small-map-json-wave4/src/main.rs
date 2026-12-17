//! Monomorphises the JSON reader of every model. The program is never run.
use serde::de::{Deserialize, Visitor};
use serde_json::{de::{Deserializer, StrRead}, Error};
use small_map::{de::MapVisitor, SmallMap};
use std::{alloc::{GlobalAlloc, Layout}, hint::black_box, io, ptr::drop_in_place};

#[allow(unused_imports)]
use {pairs::*, std::collections::{BTreeMap, VecDeque}};

type Reader = Deserializer<StrRead<'static>>;

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { malloc(l.size()) }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), 0) }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

/// Second user of each visitor, so that its methods stay out of line.
#[inline(never)]
fn second<V: Visitor<'static>>(d: &mut Reader, visitor: V) -> Result<V::Value, Error> {
    serde::Deserializer::deserialize_struct(d, "", &[], visitor)
}

/// Other users of the io::Error drop, which keep it out of line.
#[cfg(not(feature = "drop_by_reference"))]
#[no_mangle]
#[inline(never)]
pub fn keep_one(p: *mut io::Error) { unsafe { drop_in_place(p) } }
#[cfg(not(feature = "drop_by_reference"))]
#[no_mangle]
#[inline(never)]
pub fn keep_two(p: *mut [io::Error; 2]) { unsafe { drop_in_place(p) } }
#[cfg(not(feature = "drop_by_reference"))]
fn keep() { black_box([keep_one as *const (), keep_two as *const ()]); }
#[cfg(feature = "drop_by_reference")]
fn keep() { black_box(drop_in_place::<io::Error> as unsafe fn(_)); }

/// Readers of unrelated types. They only enlarge the codegen unit of serde_json::de.
struct Ballast<const N: usize>;
impl<const N: usize> io::Read for Ballast<N> {
    #[inline(never)]
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> { black_box((N, b.len())); Ok(0) }
}
#[inline(never)]
fn ballast<const N: usize>() {
    let mut d = Deserializer::from_reader(Ballast::<N>);
    black_box(serde::de::IgnoredAny::deserialize(&mut d).is_ok());
    black_box(serde_json::Value::deserialize(&mut d).is_ok());
}
macro_rules! pad { ($($n:literal)*) => { fn pad() { $( ballast::<$n>(); )* } } }
pad! { 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 }

macro_rules! models {
    ($($name:ident: $k:ty, $v:ty;)*) => {
        $(
            #[no_mangle]
            #[inline(never)]
            pub fn $name(d: &mut Reader) -> Result<SmallMap<$k, $v>, Error> { Deserialize::deserialize(d) }
        )*
        fn main() {
            keep();
            pad();
            $(
                black_box($name as *const ());
                black_box(second::<MapVisitor<$k, $v>> as *const ());
            )*
        }
    };
}
include!("../models.rs");
