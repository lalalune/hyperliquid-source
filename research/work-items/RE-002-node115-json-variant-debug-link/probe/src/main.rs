use serde::{Serializer, ser::{SerializeStructVariant, SerializeTupleVariant}};
use serde_json::{value::{RawValue, Serializer as Json}};
use std::hint::black_box;

fn main() {
    let bytes = black_box(br#"{"kind":"item"}"#);
    if let Ok(raw) = serde_json::from_slice::<&RawValue>(bytes) {
        black_box(format!("{raw:?}"));
    }
    if let Err(err) = serde_json::from_slice::<serde_json::Value>(bytes) {
        let err = black_box(&err as &dyn std::error::Error);
        black_box(err.source());
        black_box(format!("{err:?}"));
    }
    let state = Json.serialize_struct_variant("Kind", 1, "Item", 1).unwrap();
    let mut state = black_box(state);
    state.serialize_field("field", &1u64).unwrap();
    let _ = black_box(SerializeStructVariant::end(state));
    let mut tuple = Json.serialize_tuple_variant("Kind", 2, "Pair", 1).unwrap();
    tuple.serialize_field(&1u64).unwrap();
    let _ = black_box(SerializeTupleVariant::end(black_box(tuple)));
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
