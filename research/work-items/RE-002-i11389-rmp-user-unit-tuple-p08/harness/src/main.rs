#![forbid(unsafe_code)]
//! rmp-serde 1.3.0 writer of a 2-tuple (newtype over a 20-byte hash, ()) compared with node #115
//! (0x22919d0, 0x41c4670, 0x5312cf0). Independently written stand-in types; MIT.
//!
//! The element types E0..E7 only give `Tuple::serialize_element::<()>` and `Tuple::end` more users, so that both
//! stay separate functions, as they do in #115 (9 and 207 call sites there).
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// 20-byte hash written the way impl-serde 0.4.0 `impl_fixed_hash_serde` writes it: a 0x-prefixed hex string.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        impl_serde::serialize::serialize_raw(&mut slice, &self.0, s)
    }
}

/// Derived newtype: the OnlyBytes probe of rmp-serde refuses `serialize_newtype_struct` at once, so the bytes-mode
/// branch of #115 has no `to_hex_raw` call. A bare H160 element gives 493 bytes (codegen-units 16) instead of 448.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub H160);

#[derive(Serialize)]
pub struct Holder {
    pub s: BTreeSet<(User, ())>,
}
#[derive(Serialize)]
pub struct E0 {
    pub s: Vec<(u64, ())>,
    pub t: Vec<(u64, u64)>,
    pub q: Vec<(u64, u64, u8)>,
}
#[derive(Serialize)]
pub struct E1 {
    pub s: Vec<(u32, ())>,
    pub t: Vec<(u32, u64)>,
    pub q: Vec<(u64, u32, u8)>,
}
#[derive(Serialize)]
pub struct E2 {
    pub s: Vec<(u16, ())>,
    pub t: Vec<(u16, u64)>,
    pub q: Vec<(u64, u16, u8)>,
}
#[derive(Serialize)]
pub struct E3 {
    pub s: Vec<(i64, ())>,
    pub t: Vec<(i64, u64)>,
    pub q: Vec<(u64, i64, u8)>,
}
#[derive(Serialize)]
pub struct E4 {
    pub s: Vec<(i32, ())>,
    pub t: Vec<(i32, u64)>,
    pub q: Vec<(u64, i32, u8)>,
}
#[derive(Serialize)]
pub struct E5 {
    pub s: Vec<(bool, ())>,
    pub t: Vec<(bool, u64)>,
    pub q: Vec<(u64, bool, u8)>,
}
#[derive(Serialize)]
pub struct E6 {
    pub s: Vec<(String, ())>,
    pub t: Vec<(String, u64)>,
    pub q: Vec<(u64, String, u8)>,
}
#[derive(Serialize)]
pub struct E7 {
    pub s: Vec<([u8; 4], ())>,
    pub t: Vec<([u8; 4], u64)>,
    pub q: Vec<(u64, [u8; 4], u8)>,
}

fn go<T: Serialize>(h: &T) -> (Vec<u8>, Vec<u8>) {
    let mut a = rmp_serde::Serializer::new(Vec::new());
    let _ = black_box(h).serialize(&mut a);
    let mut b = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = black_box(h).serialize(&mut b);
    (a.into_inner(), b.into_inner())
}

fn main() {
    let mut s = BTreeSet::new();
    for i in 0..black_box(3u8) {
        s.insert((User(H160([i; 20])), ()));
    }
    black_box(go(&Holder { s }));
    black_box(go(&E0 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E1 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E2 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E3 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E4 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E5 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E6 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
    black_box(go(&E7 { s: black_box(Vec::new()), t: black_box(Vec::new()), q: black_box(Vec::new()) }));
}
