// Negative control: an explicit drop moves the handle to a second stack slot (274 bytes).
use rand::RngCore;

#[inline(never)]
pub fn random_u32() -> u32 {
    let mut rng = rand::thread_rng();
    let word = rng.next_u32();
    drop(rng);
    word
}
