use serde::Deserialize;
#[derive(Deserialize)]
pub struct Tracker {
    a: Vec<u64>,
    b: [u64; 8],
}
#[derive(Deserialize)]
pub enum Map {
    Small(Vec<u64>),
    Large(u64),
}
#[derive(Deserialize)]
pub struct Votes {
    a: Map,
    b: [u64; 6],
}
#[derive(Deserialize)]
pub struct All {
    a: Tracker,
    b: Votes,
    c: Tracker,
    d: Votes,
}
#[no_mangle]
pub fn parse(bytes: &[u8]) -> Result<All, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}
