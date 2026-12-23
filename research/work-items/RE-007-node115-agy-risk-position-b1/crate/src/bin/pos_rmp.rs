#![forbid(unsafe_code)]
use node115_agy_risk_position_b1::{Leverage, Position};
use serde::Serialize;
use std::hint::black_box;
use std::num::NonZeroU32;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct KeyCaller {
    k1: i64,
    k2: u64,
    k3: NonZeroU32,
}

fn main() {
    black_box(
        <KeyCaller as Serialize>::serialize::<&mut rmp_serde::Serializer<&mut Vec<u8>>> as fn(_, _) -> _,
    );
    black_box(
        <Leverage as Serialize>::serialize::<&mut rmp_serde::Serializer<&mut Vec<u8>>> as fn(_, _) -> _,
    );
    black_box(
        <Leverage as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as fn(_, _) -> _,
    );
    black_box(
        <Position as Serialize>::serialize::<&mut rmp_serde::Serializer<&mut Vec<u8>>> as fn(_, _) -> _,
    );
    black_box(
        <Position as Serialize>::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as fn(_, _) -> _,
    );
}
