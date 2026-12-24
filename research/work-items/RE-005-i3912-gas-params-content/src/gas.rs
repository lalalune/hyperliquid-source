//! The parameters of a gas auction change.
use crate::unvalidated::Unvalidated;
use crate::weigh::{steps, steps_100, Weigh};
use serde::Serialize;
use std::num::NonZeroU64;

/// The names are strings of the target. What the letters stand for is unknown.
#[derive(Serialize)]
pub struct GasAuctionChangeParams {
    pub d: Option<Unvalidated<NonZeroU64>>,
    pub s: Option<Unvalidated<u64>>,
    pub i: Option<Unvalidated<NonZeroU64>>,
    pub m: Unvalidated<u64>,
}

impl Weigh for GasAuctionChangeParams {
    #[inline(never)]
    fn weigh(&self, w: &mut [u64; 16]) {
        steps_100!(w); steps_100!(w); steps_100!(w); steps_100!(w); steps_100!(w);
        steps_100!(w); steps_100!(w); steps_100!(w); steps_100!(w); steps_100!(w);
        steps_100!(w); steps_100!(w); steps_100!(w); steps_100!(w); steps_100!(w);
    }
}
