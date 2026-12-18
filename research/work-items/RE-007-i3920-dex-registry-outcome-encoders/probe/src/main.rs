mod wire;
use serde::Serialize;
use std::hint::black_box;
use wire::{gas::*, reference_oracle::*, outcome_deploy::*, outcome_meta::*};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn one<T: Serialize, S: serde::Serializer>(x: &T, s: S) {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = T::serialize::<S>;
    let _ = black_box(black_box(f)(x, s));
}
#[inline(never)]
fn rmp<T: Serialize + Default>() {
    let x = black_box(T::default());
    type W = fn(&[u8]);
    let _: Option<W> = None;
    for f in black_box([rmp_serde::to_vec::<T> as fn(&T) -> Result<Vec<u8>, rmp_serde::encode::Error>, rmp_serde::to_vec_named::<T>]) {
        let _ = black_box(f(&x));
    }
    one(&x, &mut rmp_serde::Serializer::new(Vec::new()));
    one(&x, &mut rmp_serde::Serializer::new(Vec::new()).with_struct_map());
}
#[inline(never)]
fn json<T: Serialize + Default>() {
    let x = black_box(T::default());
    let mut v = Vec::new();
    one(&x, &mut serde_json::Serializer::new(&mut v));
}
fn main() {
    rmp::<OutcomeArgs>();
    rmp::<RegisterQuestion>();
    rmp::<TemplateInstance>();
    rmp::<GasAuction>();
    rmp::<ReferenceOracleConfigs>();
    rmp::<GasAuctionSibling>();
    rmp::<ReferenceOracleConfigsSibling>();
    json::<OutcomeMeta>();
    json::<OutcomeSpec>();
    json::<Question>();
    json::<Deployer>();
}
