use serde::{__private229::de::ContentVisitor, de::DeserializeSeed};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
pub fn read_content() {
    let mut track = serde_path_to_error::Track::new();
    let mut json = serde_json::Deserializer::from_slice(black_box(b"{}"));
    let de = serde_path_to_error::Deserializer::new(&mut json, &mut track);
    let _ = black_box(ContentVisitor::new().deserialize(de));
    let _ = black_box(serde_json::from_slice::<Vec<u64>>(black_box(b"[]")));
    #[cfg(feature = "value")]
    let _ = black_box(serde_json::from_slice::<serde_json::Value>(black_box(b"{}")));
    #[cfg(feature = "reader")]
    let _ = black_box(serde_json::from_reader::<_, Vec<u64>>(std::io::Cursor::new(b"[]")));
}
