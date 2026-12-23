use serde::{ser::SerializeTuple, Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Sink = &'static mut rmp_serde::encode::FallibleWriter;
type S = rmp_serde::Serializer<Sink>;
type O = rmp_serde::Serializer<Vec<u8>>;

use std::sync::Arc;
#[derive(Serialize)]
struct Batch {
    signed_actions: Vec<String>,
    broadcaster: [u8; 20],
    broadcaster_nonce: u64,
}
#[derive(Serialize)]
struct Other {
    signed_actions: Vec<u64>,
    broadcaster: [u8; 20],
    broadcaster_nonce: u64,
}
struct Shared<T>(Arc<T>);
impl<T: Serialize> Serialize for Shared<T> {
    #[inline(always)]
    fn serialize<V: Serializer>(&self, v: V) -> Result<V::Ok, V::Error> {
        self.0.as_ref().serialize(v)
    }
}
type Pair = ([u8; 32], Shared<Batch>);
type Pair2 = ([u8; 32], Shared<Other>);
const _: () = assert!(std::mem::size_of::<Pair>() == 40 && std::mem::offset_of!(Pair, 1) == 32);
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
