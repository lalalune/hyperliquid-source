//! RE-002 #11389 / #11390 (project-authored, MIT):
//! Independently compiled Rust 1.95.0 ThinLTO replacements for four node #115 partial windows:
//!   1. 0x29e9a40 (96 B):  drop_in_place::<ArcLike224>  (224-byte Vec element, out-of-line Vec::drop)
//!   2. 0x29e9260 (173 B): drop_in_place::<ArcLike64>   (64-byte Vec element, inlined Vec::drop + OOL elem drop)
//!   3. 0x36e0eb0 (106 B): drop_in_place::<FourVecU64>  (four contiguous Vec<u64> fields)
//!   4. 0x3b6a760 (120 B): <ByteDe as serde_core::de::Deserializer>::deserialize_any (unsigned byte rejection)
#![allow(dead_code)]

use std::fmt;
use std::hint::black_box;
use serde_core::de::{self, Deserializer, Visitor};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// --- 1. 0x29e9a40 (96 B): 16-byte header + Vec of 224-byte (0xe0) elements, Vec::drop out-of-line ---
#[repr(C)]
pub struct Elem224(pub Vec<u64>, pub Vec<u64>, pub Vec<u64>, pub String, pub [u64; 16]);
const _: () = assert!(std::mem::size_of::<Elem224>() == 0xe0);

#[repr(C)]
pub struct ArcLike224(pub u64, pub u64, pub Vec<Elem224>);

mod elem224_users {
    use super::*;
    #[inline(never)] pub fn f1(v: Vec<Elem224>) { black_box(&v); }
    #[inline(never)] pub fn f2(v: Option<Vec<Elem224>>) { black_box(&v); }
    #[inline(never)] pub fn f3(v: (u64, Vec<Elem224>)) { black_box(&v); }
    #[inline(never)] pub fn f4(v: (u64, u64, Vec<Elem224>)) { black_box(&v); }
    #[inline(never)] pub fn f5(v: ArcLike224) { black_box(&v); }
    pub fn touch() {
        black_box(std::ptr::drop_in_place::<ArcLike224> as *const ());
        black_box(f1 as *const ());
        black_box(f2 as *const ());
        black_box(f3 as *const ());
        black_box(f4 as *const ());
        black_box(f5 as *const ());
    }
}

// --- 2. 0x29e9260 (173 B): 16-byte header + Vec of 64-byte (0x40) elements, OOL element drop ---
pub struct Elem64(pub [u64; 8]);
const _: () = assert!(std::mem::size_of::<Elem64>() == 0x40);
impl Drop for Elem64 {
    #[inline(never)]
    fn drop(&mut self) {
        let p = black_box(self);
        if p.0[0] == 7 { panic!("elem64"); }
    }
}

#[repr(C)]
pub struct ArcLike64(pub u64, pub u64, pub Vec<Elem64>);

// --- 3. 0x36e0eb0 (106 B): four contiguous Vec<u64> fields ---
#[repr(C)]
pub struct FourVecU64(pub Vec<u64>, pub Vec<u64>, pub Vec<u64>, pub Vec<u64>);

// --- 4. 0x3b6a760 (120 B): unsigned-byte Deserializer::deserialize_any rejection for 32-byte Visitor ---
pub struct Vis32(pub &'static str, pub &'static str);
pub struct BigVal(pub [u64; 8]);
impl<'de> Visitor<'de> for Vis32 {
    type Value = BigVal;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.0)?;
        f.write_str(self.1)
    }
}

pub struct ByteDe(pub u8);
impl<'de> Deserializer<'de> for ByteDe {
    type Error = rmp_serde::decode::Error;

    #[inline(never)]
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::invalid_type(
            de::Unexpected::Unsigned(self.0.into()),
            &visitor,
        ))
    }

    serde_core::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf option
        unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

#[inline(never)]
fn other_err() -> rmp_serde::decode::Error {
    de::Error::custom(format_args!("other {}", black_box(42u64)))
}

#[inline(never)]
fn call_byte_de(x: u8) -> Result<BigVal, rmp_serde::decode::Error> {
    ByteDe(x).deserialize_any(Vis32("type", "enum Action variant a"))
}

fn main() {
    elem224_users::touch();
    black_box(std::ptr::drop_in_place::<ArcLike64> as *const ());
    black_box(std::ptr::drop_in_place::<FourVecU64> as *const ());
    black_box(call_byte_de as *const ());
    black_box(<ByteDe as Deserializer>::deserialize_any::<Vis32> as *const ());
    black_box(other_err as *const ());
}
