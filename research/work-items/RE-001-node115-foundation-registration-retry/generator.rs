#[cfg(not(split))]
use crate::clock;
use rand::RngCore;

#[inline(never)]
pub fn fresh_name() -> String {
    let mut rng = rand::thread_rng();
    let word = rng.next_u32();
    // Edition 2021 releases a named string before the RNG handle.
    let name = format!("{}_{word}", clock::utc_now());
    name.replace(' ', "_")
}
