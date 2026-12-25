//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use errm::{Code, Error, Unchecked};
use l1::{
    fixed::{ltv, rate_curve, Curve, RawCurve},
    spot_meta::SpotMeta,
    token_px::{px_bound, px_or_one, Update},
    usdc::usdc_px,
};
use rust_decimal::Decimal;
use std::{hint::black_box, num::NonZeroU64};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(ltv as fn(Decimal) -> Result<Option<u64>, Code>);
    black_box(rate_curve as fn(RawCurve) -> Result<Curve, Error>);
    black_box(usdc_px as fn(u64, &SpotMeta, f64, f64) -> Option<NonZeroU64>);
    black_box(px_or_one as fn(Option<Unchecked<String>>, u64, &SpotMeta) -> Result<Update, Error>);
    black_box(px_bound as fn(Option<Unchecked<String>>, u64, &SpotMeta) -> Result<Update, Error>);
}
