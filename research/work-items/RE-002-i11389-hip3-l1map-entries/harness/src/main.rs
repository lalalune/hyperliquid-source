//! RE-002 #11389, copied from RE-010-alt-action-serializers/harness/src/bin/owned.rs: only MessagePack with field names from a serializer that owns its vector. Alone in its crate, one format merges into other units than beside the rest.
use node115_alt_trading_action_serialize::Action;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Serialize;
fn f(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn main() {
    black_box(f as fn(&_) -> _);
}
