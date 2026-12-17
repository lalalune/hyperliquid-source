// Clean-room probe for node #115 window 0x5a70e20: one u32 from rand 0.8.5's
// thread-local generator. `rand::random::<u32>()` and a named handle
// (`let mut rng = rand::thread_rng(); rng.next_u32()`) compile to the same bytes.
use rand::RngCore;

#[inline(never)]
pub fn random_u32() -> u32 {
    rand::thread_rng().next_u32()
}
