#![allow(dead_code)]
use serde::Deserialize;
#[derive(Deserialize)]
enum Map {
    A([u64; 4]),
    B(u64),
}
#[derive(Deserialize)]
struct Row0 {
    data: Map,
    a0: [u64; 26],
}
#[derive(Deserialize)]
struct Row1 {
    data: Map,
    a0: [u64; 32],
    a1: [u64; 24],
}
#[derive(Deserialize)]
struct Row2 {
    data: Map,
    a0: [u64; 32],
    a1: [u64; 32],
    a2: [u64; 32],
    a3: [u64; 7],
}
#[derive(Deserialize)]
struct Row3 {
    data: Map,
    a0: [u64; 32],
    a1: [u64; 5],
}
#[derive(Deserialize)]
struct Row4 {
    data: Map,
    a0: [u64; 32],
    a1: [u64; 32],
    a2: [u64; 32],
    a3: [u64; 32],
    a4: [u64; 32],
    a5: [u64; 32],
    a6: [u64; 32],
    a7: [u64; 32],
    a8: [u64; 32],
    a9: [u64; 32],
    a10: [u64; 32],
    a11: [u64; 18],
}
#[derive(Deserialize)]
struct Row5 {
    data: Vec<u64>,
    a0: [u64; 20],
}
#[derive(Deserialize)]
pub struct All {
    a0: Row0,
    a1: Row1,
    a2: Row2,
    a3: Row3,
    a4: Row4,
    a5: Row5,
    a6: Row0,
    a7: Row1,
    a8: Row2,
    a9: Row3,
    a10: Row4,
    a11: Row5,
}
#[no_mangle]
pub fn parse(bytes: &[u8]) -> Result<All, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}
