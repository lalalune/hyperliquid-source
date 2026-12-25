#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize::{
    outcome::OutcomeDeployOperation,
    validator::{CValidatorAction, NodeIp},
    vote_global::UnvalidatedReferenceOracleConfigChange,
    Action,
};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn drive<T: Serialize>() {
    black_box(owned::<T> as fn(&T) -> _);
    black_box(rmp_serde::to_vec_named::<T> as fn(&T) -> _);
}
fn main() {
    drive::<CValidatorAction>();
    drive::<NodeIp>();
    drive::<UnvalidatedReferenceOracleConfigChange>();
    drive::<OutcomeDeployOperation>();
    black_box(serde_json::to_vec::<OutcomeDeployOperation> as fn(&_) -> _);
    #[cfg(action)]
    drive::<Action>();
    #[cfg(action)]
    black_box(serde_json::to_vec::<Action> as fn(&_) -> _);
    let mut v: Vec<u64> = black_box(Vec::new());
    v.reserve(black_box(7));
    black_box(v);
}
