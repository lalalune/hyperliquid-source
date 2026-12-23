use serde::{ser::SerializeTuple, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Sink = &'static mut rmp_serde::encode::FallibleWriter;
type S = rmp_serde::Serializer<Sink>;
type O = rmp_serde::Serializer<Vec<u8>>;

use std::collections::VecDeque;
#[derive(Serialize)]
struct Quorum {
    h: [u8; 32],
    a: VecDeque<([u8; 20], u64)>,
    b: VecDeque<([u8; 20], u64)>,
}
#[derive(Serialize)]
struct Other {
    h: [u8; 32],
    a: VecDeque<u64>,
    b: VecDeque<u64>,
}
type Pair = (u64, Quorum);
type Pair2 = (u64, Other);
const _: () = assert!(std::mem::size_of::<Pair>() == 104 && std::mem::offset_of!(Pair, 1) == 8);
fn main() {
    black_box(Vec::<u64>::reserve as *const ());
    black_box(<&mut S as Serializer>::collect_seq::<std::slice::Iter<'static, Pair>> as *const ());
    black_box(<&mut S as Serializer>::collect_seq::<std::slice::Iter<'static, Pair2>> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(Vec::<u64>::try_reserve as *const ());
    black_box(Vec::<u16>::try_reserve as *const ());
    black_box(<<&mut S as Serializer>::SerializeTuple as SerializeTuple>::end as *const ());
    black_box(<<&mut O as Serializer>::SerializeTuple as SerializeTuple>::end as *const ());
    black_box(rmp::encode::write_array_len::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_uint::<Vec<u8>> as *const ());
    black_box(rmp::encode::write_array_len::<Sink> as *const ());
    black_box(rmp::encode::write_uint::<Sink> as *const ());
}
