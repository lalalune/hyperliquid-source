#[cfg(not(split))]
use crate::clock;
use rand::RngCore;

#[inline(never)]
pub fn fresh_name() -> String {
    let mut rng = rand::thread_rng();
    let word = rng.next_u32();
    format!("{}_{word}", clock::utc_now()).replace(' ', "_")
}
