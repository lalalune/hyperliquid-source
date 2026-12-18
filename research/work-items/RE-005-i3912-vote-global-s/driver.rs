#![cfg_attr(control, allow(unused_imports))]
use node115_alt_trading_action_serialize::{types::H160, validator::CSigner};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
}
#[derive(Serialize)]
pub enum VoteGlobalAction {
    S { s: CSigner },
}
fn main() {
    use serde::{__private229::ser::content::ContentSerializer, Serializer};
    #[cfg(json)]
    {
        #[cfg(not(control))]
        black_box(
            ContentSerializer::<serde_json::Error>::serialize_newtype_struct::<H160>
                as fn(_, _, _) -> _,
        );
        black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    }
    #[cfg(rmp)]
    {
        #[cfg(not(control))]
        black_box(
            ContentSerializer::<rmp_serde::encode::Error>::serialize_newtype_struct::<H160>
                as fn(_, _, _) -> _,
        );
        black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    }
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
