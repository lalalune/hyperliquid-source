// Build control for node #115 FDE 0x273fe80 (MIT): the same draw made through a forwarding wrapper.
use k256::NonZeroScalar;
use rand::rngs::ThreadRng;

#[inline(never)]
pub fn nonzero_draw(rng: &mut ThreadRng) -> NonZeroScalar {
    NonZeroScalar::random(rng)
}

#[inline(never)]
pub fn nonzero_instance() -> fn(&mut ThreadRng) -> NonZeroScalar {
    nonzero_draw
}
