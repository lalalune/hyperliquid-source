//! Clean-room model for the RE-012 dec24 wave 16 window of node #115 (issue #3927).
//! Compiled and compared only; the program is never run. Type and field names are ours.
#![allow(dead_code)]
use serde::Serialize;
use std::hint::black_box;
use std::net::Ipv4Addr;

mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// One variant named `Ip`, written as a one-entry map.
#[derive(Serialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

/// The record that owns the list whose writer is compared.
#[derive(Serialize)]
pub struct Config {
    node_ips: Vec<NodeIp>,
    chain: String,
}

// The rest stands for other saved types. It keeps the writers shared by several types separate functions.
#[derive(Serialize)]
pub enum KindA {
    Aa(Ipv4Addr),
    Bb(Ipv4Addr),
    Cc(u64),
}
#[derive(Serialize)]
pub enum KindB {
    Xa(Ipv4Addr),
    Yb(String),
}
#[derive(Serialize)]
pub struct OtherA {
    kinds: Vec<KindA>,
    ip: NodeIp,
}
#[derive(Serialize)]
pub struct OtherB {
    kinds: Vec<KindB>,
    words: Vec<u64>,
    pairs: Vec<(u64, u64)>,
    names: Vec<String>,
}

pub mod fu {
    use super::*;
    /// The one route by which every record is saved.
    #[inline(never)]
    pub fn write_value<T: Serialize>(v: &T) -> Vec<u8> {
        rmp_serde::to_vec_named(v).unwrap()
    }
}

// Vectors with other element sizes, so that the growth function keeps its layout arguments.
#[inline(never)]
pub fn grow8(v: &mut Vec<u64>, x: u64) {
    v.push(x)
}
#[inline(never)]
pub fn grow32(v: &mut Vec<[u64; 4]>, x: [u64; 4]) {
    v.push(x)
}

fn main() {
    black_box((
        grow8 as fn(&mut _, _),
        grow32 as fn(&mut _, _),
        fu::write_value::<Config> as fn(&_) -> _,
        fu::write_value::<OtherA> as fn(&_) -> _,
        fu::write_value::<OtherB> as fn(&_) -> _,
    ));
}
