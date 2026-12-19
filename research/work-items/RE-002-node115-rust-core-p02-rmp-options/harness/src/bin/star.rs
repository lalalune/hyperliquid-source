//! Option<StarRestriction> read by rmp-serde 1.3.0 from struct fields (enum name and variants of #115; field names are stand-ins).
use serde::Deserialize;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Two unit variants serialized as s and v: the variant table each #115 copy passes to deserialize_enum.
#[derive(Deserialize, Debug, Clone, Copy)]
pub enum StarRestriction {
    #[serde(rename = "s")]
    S,
    #[serde(rename = "v")]
    V,
}

#[derive(Deserialize, Debug)]
pub struct A { pub x: u64, pub r: Option<StarRestriction> }
#[derive(Deserialize, Debug)]
pub struct B { pub r: Option<StarRestriction>, pub n: String }
#[derive(Deserialize, Debug)]
pub struct C { pub q: Option<StarRestriction>, pub v: Vec<u64>, pub z: Option<StarRestriction> }

fn main() {
    let input: Vec<u8> = std::env::args().nth(1).unwrap_or_default().into_bytes();
    let a: Result<A, _> = rmp_serde::from_slice(&input);
    let b: Result<B, _> = rmp_serde::from_slice(&input);
    let c: Result<C, _> = rmp_serde::from_slice(&input);
    println!("{:?} {:?} {:?}", a, b, c);
}
