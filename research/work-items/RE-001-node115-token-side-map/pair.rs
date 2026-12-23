use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Sink = &'static mut rmp_serde::encode::FallibleWriter;
type S = rmp_serde::Serializer<Sink>;
#[derive(Serialize)]
#[serde(transparent)]
struct Token(u64);
fn main() {
    black_box(
        <<&mut S as Serializer>::SerializeTuple as serde::ser::SerializeTuple>::end as *const (),
    );
    black_box(<&mut S as Serializer>::serialize_newtype_struct::<[Token; 2]> as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(rmp::encode::write_uint::<Sink> as *const ());
    black_box(rmp::encode::write_array_len::<Sink> as *const ());
    black_box(<(&u64, &u64)>::serialize::<&mut S> as *const ());
}
