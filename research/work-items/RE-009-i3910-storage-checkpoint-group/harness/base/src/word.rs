//! 0x1501360, source of RE-001-node115-foundation-registration-retry.
use crate::clock;
use rand::RngCore;

#[inline(never)]
pub fn word() -> String {
    let mut rng = rand::thread_rng();
    let word = rng.next_u32();
    // Edition 2021 releases a named string before the RNG handle.
    let name = format!("{}_{word}", clock::utc_now());
    name.replace(' ', "_")
}
