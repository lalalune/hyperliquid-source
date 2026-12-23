#![allow(dead_code)]
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

#[derive(Clone)]
pub struct E(pub String, pub String, pub String, pub Vec<u64>, pub Option<String>, pub [u64; 26]);

#[used]
static VEC_CLONE: fn(&Vec<E>) -> Vec<E> = <Vec<E> as Clone>::clone;

copies! {
    b12_ve: Bytes<12> => Vec<crate::E>;
}
