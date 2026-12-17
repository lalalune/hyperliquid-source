#![forbid(unsafe_code)]
//! Build-only driver for comparing the owned and borrowed writer specializations.
use node115_fee_bucket::UserFeeBucket;
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn owned<T: Serialize>(value: &T) -> Vec<u8> {
    let mut writer = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    value.serialize(&mut writer).unwrap();
    writer.into_inner()
}

fn encode<T: Serialize>(value: T) {
    let value = black_box(value);
    black_box(owned(&value));
    black_box(rmp_serde::to_vec(&value).unwrap());
    black_box(rmp_serde::to_vec_named(&value).unwrap());
}

#[derive(Default, Serialize)]
struct MakerFractionTier {
    maker_fraction_cutoff: f64,
    add: f64,
}

#[derive(Default, Serialize)]
struct StakeDiscountTier {
    boms: f64,
    discount: f64,
}

#[derive(Default, Serialize)]
struct VipFees {
    ntl_cutoff: u64,
    rates: [f64; 4],
    staking_keep_frac_for_referrer: f64,
}

fn main() {
    encode(UserFeeBucket::default());
    encode(MakerFractionTier::default());
    encode(StakeDiscountTier::default());
    encode(VipFees::default());
    encode(Vec::<VipFees>::new());
    encode(Vec::<StakeDiscountTier>::new());
    encode(Vec::<MakerFractionTier>::new());
    encode((0u64, 0i64));
}
