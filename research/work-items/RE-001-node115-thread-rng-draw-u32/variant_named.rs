// Same draw through a named handle; expected to give the same bytes as draw.rs.
use rand::RngCore;

#[inline(never)]
pub fn random_u32() -> u32 {
    let mut rng = rand::thread_rng();
    rng.next_u32()
}
