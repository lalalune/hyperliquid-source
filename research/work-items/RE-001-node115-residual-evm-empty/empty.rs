// Serde layout probe for node #115. The empty variant carries no fields.
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
enum EvmDbSerde {
    NoEvmDb {},
}

fn reserve(v: &mut Vec<u64>, count: usize) {
    v.reserve(count);
}

fn main() {
    type Writer<'a> =
        &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
    black_box(EvmDbSerde::serialize::<Writer<'static>> as *const ());
    black_box(<Writer as Serializer>::collect_str::<str> as *const ());
    black_box(reserve as fn(&mut Vec<u64>, usize));
}
