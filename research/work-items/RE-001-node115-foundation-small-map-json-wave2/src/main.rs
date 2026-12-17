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

macro_rules! models {
    ($($name:ident: $k:ty, $v:ty;)*) => {
        $(
            #[no_mangle]
            #[inline(never)]
            pub fn $name(d: &mut Reader) -> Result<SmallMap<$k, $v>, Error> { Deserialize::deserialize(d) }
        )*
        fn main() {
            keep();
            $(
                black_box($name as *const ());
                black_box(second::<MapVisitor<$k, $v>> as *const ());
            )*
        }
    };
}
include!("../models.rs");
