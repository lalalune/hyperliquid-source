//! The parts of the state that are written, each behind a name, through `to_vec_named` (a borrowed writer). The writers over a vector of their own
//! come from rmp-serde itself, which buffers the elements of a sequence of unknown length. Which parts exist decides what is inlined.
use super::*;
use rmp_serde::encode::Error;
use std::hint::black_box;

#[inline(never)]
fn named<T: Serialize>(x: &T) -> Result<Vec<u8>, Error> { rmp_serde::to_vec_named(x) }

pub fn run() {
    #[cfg(n_spot)] black_box(named::<spot::SpotClearinghouse> as fn(&spot::SpotClearinghouse) -> _);
    #[cfg(n_perp)] black_box(named::<oracle_hip3::Clearinghouse> as fn(&oracle_hip3::Clearinghouse) -> _);
    #[cfg(n_fee)] black_box(named::<trackers::FeeTracker> as fn(&trackers::FeeTracker) -> _);
}
