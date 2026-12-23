#![forbid(unsafe_code)]
use perpdex_rmp::*;
use rmp_serde::config::{DefaultConfig, StructMapConfig};
use serde::Serialize;
use std::fs::File;
use std::hint::black_box;
use std::io::BufWriter;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn pin<T: Serialize>() {
    type S1 = rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>;
    type S2<'a> = rmp_serde::Serializer<&'a mut BufWriter<File>, StructMapConfig<DefaultConfig>>;
    black_box(<T as Serialize>::serialize::<&'static mut S1> as fn(&T, &'static mut S1) -> Result<(), _>);
    black_box(<T as Serialize>::serialize::<&'static mut S2<'static>> as fn(&T, &'static mut S2<'static>) -> Result<(), _>);
    black_box(rmp_serde::to_vec_named::<T> as fn(&T) -> Result<Vec<u8>, _>);
}

/// Only the Vec<u8> and to_vec_named (&mut Vec<u8>) writers, the two #115 has for PerpDex.
fn pin_vec<T: Serialize>() {
    type S1 = rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>;
    black_box(<T as Serialize>::serialize::<&'static mut S1> as fn(&T, &'static mut S1) -> Result<(), _>);
    black_box(rmp_serde::to_vec_named::<T> as fn(&T) -> Result<Vec<u8>, _>);
}

fn main() {
    pin::<FundingTracker>();
    pin_vec::<PerpDex>();
    pin::<BoolCompany>();
}
