#![allow(dead_code)]
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::{
    collections::{BTreeMap, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};
type Obj = indexmap::IndexMap<String, Value>;
enum Value {
    Null,
    Bool(bool),
    Number([u64; 2]),
    Text(String),
    Array(Vec<Value>),
    Object(Obj),
}
type Map = BTreeMap<String, Value>;
const _: () = assert!(size_of::<Value>() == 72);
fn main() {
    black_box(drop_in_place::<Map> as *const ());
    black_box(IntoIter::<String, Value>::next as *const ());
    black_box(drop_in_place::<Value> as *const ());
}
