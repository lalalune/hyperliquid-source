use serde::{ser::SerializeTuple, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Sink = &'static mut rmp_serde::encode::FallibleWriter;
type S = rmp_serde::Serializer<Sink>;
type O = rmp_serde::Serializer<Vec<u8>>;
type Pair = (u64, u64);
type Rows = std::iter::Copied<std::slice::Iter<'static, Pair>>;
type Ring = std::iter::Copied<std::collections::vec_deque::Iter<'static, Pair>>;
fn main() {
    black_box(<&mut S as Serializer>::collect_seq::<Rows> as *const ());
    black_box(<&mut S as Serializer>::collect_seq::<Ring> as *const ());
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
