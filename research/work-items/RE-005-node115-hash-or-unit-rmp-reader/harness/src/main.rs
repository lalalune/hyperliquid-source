use primitive_types::{H160, H256};
use rmp_serde::decode::Error;
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Two variants: a 32-byte hash read as hex text, and one without data.
#[derive(Deserialize, Clone, Debug)]
pub enum HashOrUnit { Hash(H256), Unit }
#[derive(Deserialize)]
pub enum Two { A, B }
#[derive(Deserialize)]
pub enum Num { A(u64), B }

fn main() {
    black_box(rmp_serde::from_slice::<HashOrUnit> as fn(&'static [u8]) -> Result<HashOrUnit, Error>);
    black_box(rmp_serde::from_slice::<Vec<HashOrUnit>> as fn(&'static [u8]) -> Result<Vec<HashOrUnit>, Error>);
    black_box(rmp_serde::from_slice::<(HashOrUnit, H160)> as fn(&'static [u8]) -> Result<(HashOrUnit, H160), Error>);
    black_box(rmp_serde::from_slice::<(H256, H160)> as fn(&'static [u8]) -> Result<(H256, H160), Error>);
    black_box(rmp_serde::from_slice::<Two> as fn(&'static [u8]) -> Result<Two, Error>);
    black_box(rmp_serde::from_slice::<Num> as fn(&'static [u8]) -> Result<Num, Error>);
}
