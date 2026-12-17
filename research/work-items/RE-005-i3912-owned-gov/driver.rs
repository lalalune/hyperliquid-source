#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize::{types::*, validator::CValidatorAction, Action};
use serde::Serialize;
use std::{collections::BTreeSet, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
#[derive(Serialize)]
// Extra users of common field types keep generic writers reachable. No schema claim.
struct Other {
    f0_0: Nonce,
    f0_1: Nonce,
    f0_2: Nonce,
    f0_3: Nonce,
    f0_4: Nonce,
    f0_5: Nonce,
    f1_0: Units,
    f1_1: Units,
    f1_2: Units,
    f1_3: Units,
    f1_4: Units,
    f1_5: Units,
    f2_0: Text,
    f2_1: Text,
    f2_2: Text,
    f2_3: Text,
    f2_4: Text,
    f2_5: Text,
    f3_0: Option<u64>,
    f3_1: Option<u64>,
    f3_2: Option<u64>,
    f3_3: Option<u64>,
    f3_4: Option<u64>,
    f3_5: Option<u64>,
    f4_0: Data,
    f4_1: Data,
    f4_2: Data,
    f4_3: Data,
    f4_4: Data,
    f4_5: Data,
    f5_0: Assets,
    f5_1: Assets,
    f5_2: Assets,
    f5_3: Assets,
    f5_4: Assets,
    f5_5: Assets,
}
#[derive(Serialize)]
struct Data(EvmBytes);
#[derive(Serialize)]
struct Assets(BTreeSet<Asset>);
fn main() {
    black_box(owned::<Action> as fn(&Action) -> _);
    black_box(owned::<CValidatorAction> as fn(&CValidatorAction) -> _);
    black_box(rmp_serde::to_vec_named::<CValidatorAction> as fn(&CValidatorAction) -> _);
    black_box(owned::<Other> as fn(&Other) -> _);
}
