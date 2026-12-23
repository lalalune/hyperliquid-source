#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use alloy_primitives::B256;
use std::hint::black_box;
pub mod a { #[inline(never)] pub fn s(x: &[u8]) -> bool { serde_json::from_slice::<alloy_primitives::B256>(x).is_ok() } }
pub mod a2 {
    #[inline(never)] pub fn s256(x: &[u8]) -> bool { serde_json::from_slice::<alloy_primitives::FixedBytes<256>>(x).is_ok() }
    #[inline(never)] pub fn s20(x: &[u8]) -> bool { serde_json::from_slice::<alloy_primitives::Address>(x).is_ok() }
    #[inline(never)] pub fn s8(x: &[u8]) -> bool { serde_json::from_slice::<alloy_primitives::FixedBytes<8>>(x).is_ok() }
}
pub mod b { #[inline(never)] pub fn r(x: &[u8]) -> bool { serde_json::from_reader::<_, alloy_primitives::B256>(x).is_ok() } }
pub mod c { #[inline(never)] pub fn t(x: &str) -> bool { serde_json::from_str::<alloy_primitives::B256>(x).is_ok() } }
pub mod c2 {
    #[inline(never)] pub fn t256(x: &str) -> bool { serde_json::from_str::<alloy_primitives::FixedBytes<256>>(x).is_ok() }
    #[inline(never)] pub fn t20(x: &str) -> bool { serde_json::from_str::<alloy_primitives::Address>(x).is_ok() }
    #[inline(never)] pub fn t8(x: &str) -> bool { serde_json::from_str::<alloy_primitives::FixedBytes<8>>(x).is_ok() }
}
pub mod st {
    #[derive(serde::Deserialize)] pub struct S1 { pub a: u8, pub b: u8 }
    #[derive(serde::Deserialize)] pub struct S2 { pub x: u8, pub y: Vec<u8>, pub z: u64 }
    #[derive(serde::Deserialize)] pub struct S3 { pub p: u8, pub q: Option<u8> }
}
pub mod ioe {
    #[inline(never)] pub fn d<T>(e: std::io::Error, t: T) -> T { drop(e); t }
    pub fn anchor() { std::hint::black_box(d::<u8> as fn(std::io::Error, u8) -> u8); std::hint::black_box(d::<u64> as fn(std::io::Error, u64) -> u64); std::hint::black_box(core::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error)); }
}
pub mod co {
    use std::hint::black_box;
    pub fn f<T: serde::de::DeserializeOwned>() {
        std::hint::black_box(core::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
        let _ = black_box(serde_json::from_slice::<T>(black_box(b"[]")).is_ok());
        let _ = black_box(serde_json::from_reader::<_, T>(black_box(b"[]".as_slice())).is_ok());
        let _ = black_box(serde_json::from_str::<T>(black_box("[]")).is_ok());
    }
    #[inline(never)] pub fn all() { f::<Vec<u8>>(); f::<Vec<u64>>(); f::<Vec<String>>(); f::<(u8, u8)>(); f::<[u8; 4]>(); f::<Vec<(u8, u32)>>();         f::<Vec<Vec<u8>>>(); f::<(u8, u64, u8)>(); f::<Vec<i64>>(); f::<Option<Vec<u8>>>(); f::<crate::st::S1>(); f::<crate::st::S2>(); f::<crate::st::S3>(); f::<Vec<crate::st::S1>>(); f::<std::collections::BTreeMap<String, u8>>(); }
}
pub fn run() {
    ioe::anchor();
    co::all();
    black_box(a::s as fn(&[u8]) -> bool); black_box(a2::s256 as fn(&[u8]) -> bool); black_box(a2::s20 as fn(&[u8]) -> bool); black_box(a2::s8 as fn(&[u8]) -> bool); black_box(c::t as fn(&str) -> bool); black_box(c2::t256 as fn(&str) -> bool); black_box(c2::t20 as fn(&str) -> bool); black_box(c2::t8 as fn(&str) -> bool);  
    let _ = black_box(B256::ZERO);
}
