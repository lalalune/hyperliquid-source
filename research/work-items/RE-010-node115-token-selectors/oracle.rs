//! Reference-oracle update wrapper: the inner result becomes reply 0xc.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Last = 0x1a1,
}
type Map = BTreeMap<u64, u64>;
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Map(Map) = 0xc, Done = 0xe }

#[inline(never)]
fn oracle_inner<const T: bool>(s: &mut u64, u: &User, v: &u64) -> Result<Map, Error> {
    black_box((T, s, u, v));
    black_box(Ok(Map::new()))
}

#[inline(never)]
pub fn oracle<const T: bool>(v: &u64, user: &User, s: &mut u64) -> Result<Resp, Error> {
    let map = oracle_inner::<T>(s, user, v)?;
    Ok(Resp::Map(map))
}

fn main() {
    black_box((oracle::<false> as *const (), oracle::<true> as *const ()));
}
