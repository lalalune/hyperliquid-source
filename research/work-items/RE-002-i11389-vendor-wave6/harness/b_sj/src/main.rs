#![forbid(unsafe_code)]
use l_sj::*;
use serde::Serialize;
use serde::ser::SerializeMap;
use std::hint::black_box;

#[inline(never)]
pub fn reserve_other(v2: &mut Vec<u64>, v3: &mut Vec<[u8; 24]>) {
    v2.reserve(black_box(1));
    v3.reserve(black_box(1));
}

#[inline(never)]
pub fn use_i32(buf: &mut Vec<u8>, x: i32) -> serde_json::Result<()> {
    let mut ser = serde_json::Serializer::new(buf);
    x.serialize(&mut ser)
}

#[inline(never)]
pub fn use_i32_b(buf: &mut Vec<u8>, x: i32) -> serde_json::Result<()> {
    serde_json::to_writer(buf, &x)
}

fn take_ptrs<'a, 'b: 'a, 'c>() {
    type C<'x, 'y> = serde_json::ser::Compound<'x, &'y mut Vec<u8>, serde_json::ser::CompactFormatter>;
    let f1: fn(&mut C<'a, 'b>, &str, &RpcCode) -> serde_json::Result<()> = <C<'a, 'b> as SerializeMap>::serialize_entry;
    let f2: fn(&mut C<'a, 'b>, &str, &OptRaw<'c>) -> serde_json::Result<()> = <C<'a, 'b> as SerializeMap>::serialize_entry;
    let f3: fn(&mut C<'a, 'b>, &str, &OptCow<'c>) -> serde_json::Result<()> = <C<'a, 'b> as SerializeMap>::serialize_entry;
    let f4: fn(&mut C<'a, 'b>, &str, &EvmKind) -> serde_json::Result<()> = <C<'a, 'b> as SerializeMap>::serialize_entry;
    black_box((f1 as usize, f2 as usize, f3 as usize, f4 as usize));
}

fn main() {
    let mut v1: Vec<u8> = Vec::new();
    let mut v2 = Vec::new();
    let mut v3 = Vec::new();
    reserve_other(&mut v2, &mut v3);
    black_box((&v2, &v3));
    let _ = black_box(use_i32(&mut v1, black_box(-1)));
    let _ = black_box(use_i32_b(&mut v1, black_box(-2)));
    take_ptrs();
    black_box(v1);
}
