// SPDX-License-Identifier: MIT
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
enum NoVoter {}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum ReferenceOracleScalar {
    UsdtUsdcPx,
    NativePx,
}
fn main() {
    #[cfg(not(control))]
    retain::<ReferenceOracleScalar>();
    #[cfg(not(control))]
    retain::<NoVoter>();
    let s = black_box("");
    let _ = black_box(serde_json::from_str::<NoVoter>(s));
    let _ = black_box(serde_json::from_str::<ReferenceOracleScalar>(s));
    let _ = black_box(serde_json::from_str::<Vec<NoVoter>>(s));
    let _ = black_box(serde_json::from_str::<Vec<ReferenceOracleScalar>>(s));
}
#[cfg(not(control))]
fn retain<T>() {
    use std::ptr::drop_in_place;
    type E = serde_json::Error;
    black_box(drop_in_place::<Result<T, E>> as *const ());
    black_box(drop_in_place::<Vec<Result<T, E>>> as *const ());
    black_box(drop_in_place::<E> as *const ());
}
