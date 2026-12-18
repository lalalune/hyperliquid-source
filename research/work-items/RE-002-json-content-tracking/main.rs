use serde::{__private229::de::ContentVisitor, de::DeserializeSeed};
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    let mut track = serde_path_to_error::Track::new();
    let mut json = serde_json::Deserializer::from_slice(std::hint::black_box(b"{}"));
    let de = serde_path_to_error::Deserializer::new(&mut json, &mut track);
    let _ = std::hint::black_box(ContentVisitor::new().deserialize(de));
    let _ = std::hint::black_box(serde_json::from_slice::<Vec<u64>>(std::hint::black_box(b"[]")));
}
