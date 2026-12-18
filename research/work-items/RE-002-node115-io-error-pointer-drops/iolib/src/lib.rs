use serde::Deserialize;
use std::hint::black_box;
use std::collections::BTreeMap;

#[derive(Deserialize, Debug)]
pub struct WireA { tag: String, nums: Vec<u64>, map: BTreeMap<String, i64>, opt: Option<String> }
#[derive(Deserialize, Debug)]
pub struct WireB { name: String, xs: Vec<String>, n: u64 }

pub mod a { pub fn go(b: &[u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<super::WireA>(b)); } }
pub mod b { pub fn go(b: &[u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<super::WireB>(b)); } }
pub mod c { pub fn go(p: &str) { let _ = std::hint::black_box(std::fs::read(p)); let _ = std::hint::black_box(std::fs::metadata(p)); } }


#[derive(Deserialize, Debug)]
pub struct Vd48 { s: String, a: u64, b: u64, c: u64 }
#[derive(Deserialize, Debug)]
pub struct Vd32 { s: String, a: u64 }
#[derive(Deserialize, Debug)]
pub enum EnumU { A(u32, String), B(u32, Vec<u64>) }
#[derive(Deserialize, Debug)]
pub enum EnumV { A(String), B(Vec<u64>) }

pub mod d {
    pub fn go(b: &[u8]) {
        let _ = std::hint::black_box(rmp_serde::from_slice::<super::Vd48>(b));
        let _ = std::hint::black_box(rmp_serde::from_slice::<super::Vd32>(b));
        let _ = std::hint::black_box(rmp_serde::from_slice::<super::EnumU>(b));
        let _ = std::hint::black_box(rmp_serde::from_slice::<super::EnumV>(b));
        let _ = std::hint::black_box(rmp_serde::from_slice::<Vec<String>>(b));
        let _ = std::hint::black_box(rmp_serde::from_slice::<std::collections::VecDeque<String>>(b));
    }
}

pub fn keep_io_drop() {
    let f: unsafe fn(*mut std::io::Error) = core::ptr::drop_in_place::<std::io::Error>;
    black_box(f);
}

pub fn run() {
    keep_io_drop();
    let v: Vec<u8> = black_box(std::env::args().next().unwrap_or_default().into_bytes());
    a::go(&v); b::go(&v); d::go(&v); c::go(std::str::from_utf8(&v).unwrap_or(""));
}
