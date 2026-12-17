#![allow(dead_code, unused_imports)]
#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize::{
    unvalidated::{Unvalidated, UnvalidatedString},
    validator::{CSigner, NodeIp},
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
    black_box(owned::<Action> as fn(&Action) -> _);
    black_box(owned::<CValidatorAction> as fn(&CValidatorAction) -> _);
    black_box(rmp_serde::to_vec_named::<CValidatorAction> as fn(&CValidatorAction) -> _);
}

#[cfg(original)]
use node115_alt_trading_action_serialize::validator::CValidatorAction;
#[cfg(all(not(original), not(flat)))]
use validator::CValidatorAction;
#[cfg(all(not(original), not(flat)))]
mod validator {
    use super::*;
    include!("profile.rs");
}
#[cfg(flat)]
include!("profile.rs");
