//! Other values: they keep the shared parts of serde_json from being inlined into one reader.
use serde::de::DeserializeOwned;
use serde_json::{from_reader, from_slice, from_str};
use std::hint::black_box;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
pub struct Pair {
    pub a: u8,
    pub b: u8,
}

#[derive(Deserialize)]
pub struct Row {
    pub x: u8,
    pub y: Vec<u8>,
    pub z: u64,
}

#[derive(Deserialize)]
pub struct Maybe {
    pub p: u8,
    pub q: Option<u8>,
}

fn all<T: DeserializeOwned>() {
    black_box(core::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(from_slice::<T>(black_box(b"[]")).is_ok());
    black_box(from_reader::<_, T>(black_box(b"[]".as_slice())).is_ok());
    black_box(from_str::<T>(black_box("[]")).is_ok());
}

#[inline(never)]
pub fn read() {
    all::<Vec<u8>>();
    all::<Vec<u64>>();
    all::<Vec<String>>();
    all::<(u8, u8)>();
    all::<[u8; 4]>();
    all::<Vec<(u8, u32)>>();
    all::<Vec<Vec<u8>>>();
    all::<(u8, u64, u8)>();
    all::<Vec<i64>>();
    all::<Option<Vec<u8>>>();
    all::<Pair>();
    all::<Row>();
    all::<Maybe>();
    all::<Vec<Pair>>();
    all::<BTreeMap<String, u8>>();
}
