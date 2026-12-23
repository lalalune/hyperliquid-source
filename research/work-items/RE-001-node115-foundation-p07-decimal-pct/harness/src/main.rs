// SPDX-License-Identifier: MIT
use errm::Error;
use rust_decimal::prelude::ToPrimitive;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod usea {
    use super::*;
    #[inline(never)]
    pub fn to_f64(s: &String) -> Result<f64, Error> {
        let d = errm::parse_decimal(s)?;
        d.to_f64().ok_or(Error::E175)
    }
    /// 0x421e240: the ApproveBuilderFee maxFeeRate reader (behaviour model: src/action-dispatch/src/accounts.rs
    /// builder_fee). Error tags: E315 = 0x13b, E172 = 0xac (shared Error model, errm/src/tags.rs).
    #[inline(never)]
    pub fn builder_fee(s: &str) -> Result<u64, Error> {
        let Some(p) = s.strip_suffix('%') else { return Err(Error::E315) };
        let d = errm::parse_decimal(p).map_err(|_| Error::E315)?;
        let v = scale(d).map_err(|_| Error::E315)?;
        Ok(v)
    }
    fn scale(d: rust_decimal::Decimal) -> Result<u64, Error> {
        let m = match d.checked_mul(rust_decimal::Decimal::new(1000, 0)) { Some(m) => m, None => return Err(Error::E172) };
        if !m.fract().is_zero() { return Err(Error::E172); }
        m.to_u64().filter(|n| *n < i64::MAX as u64).ok_or_else(|| Error::E172)
    }
    // Build devices (kept from the parked 0x421e4e0 probe), not claims about the node: other users of drop_in_place::<Error> in this unit.
    #[inline(never)]
    pub fn d1(e: Error) { drop(e) }
    #[inline(never)]
    pub fn d2(e: Result<u64, Error>) -> u64 { e.unwrap_or(7) }
    #[inline(never)]
    pub fn d3(e: &mut Option<Error>) { *e = None }
}

fn main() {
    black_box(usea::d1 as *const ());
    black_box(usea::d2 as *const ());
    black_box(usea::d3 as *const ());
    black_box(usea::to_f64 as *const ());
    black_box(usea::builder_fee as *const ());
}
