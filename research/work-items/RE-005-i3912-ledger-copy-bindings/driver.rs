#![allow(dead_code, unused_imports)]
#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize::{
    outcome::OutcomeDeployOperation,
    unvalidated::{Unvalidated, UnvalidatedString},
    validator::{CSigner, NodeIp},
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
fn main() {
    #[cfg(not(noroot))]
    black_box(owned::<Action> as fn(&Action) -> _);
    #[cfg(both)]
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    #[cfg(json)]
    {
        black_box(serde_json::to_vec::<Action> as fn(&_) -> _);
        black_box(serde_json::to_vec::<OutcomeDeployOperation> as fn(&_) -> _);
        black_box(serde_json::to_vec_pretty::<Action> as fn(&_) -> _);
    }
    #[cfg(direct)]
    {
        black_box(owned::<OutcomeDeployOperation> as fn(&_) -> _);
        black_box(rmp_serde::to_vec_named::<UnvalidatedReferenceOracleConfigChange> as fn(&_) -> _);
    }
    #[cfg(vectors)]
    {
        let mut words: Vec<u64> = black_box(Vec::new());
        words.reserve(black_box(10));
        black_box(words);
        let mut z: Vec<()> = black_box(Vec::new());
        z.reserve(black_box(12));
        black_box(z);
        let mut large: Vec<[u8; 1025]> = black_box(Vec::new());
        large.reserve(black_box(2));
        black_box(large);
        black_box(
            owned::<(
                i64,
                i16,
                f64,
                f32,
                i32,
                u32,
                u16,
                u8,
                Option<String>,
                (),
                Vec<Vec<u8>>,
            )> as fn(_) -> _,
        );
    }
    black_box(owned::<validator::CValidatorAction> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<validator::CValidatorAction> as fn(&_) -> _);
}
mod validator {
    use super::*;
    include!("../RE-005-i3912-node-ip-owned/profile.rs");
}
