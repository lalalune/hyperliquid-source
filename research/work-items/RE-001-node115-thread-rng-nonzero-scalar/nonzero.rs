// Clean-room probe for node #115 FDE 0x273fe80 (MIT): elliptic-curve 0.13.8
// `NonZeroScalar::<k256::Secp256k1>::random` driven by rand 0.8.5's `ThreadRng`,
// kept out of line by taking its address.
use k256::NonZeroScalar;
use rand::rngs::ThreadRng;

#[inline(never)]
pub fn nonzero_instance() -> fn(&mut ThreadRng) -> NonZeroScalar {
    NonZeroScalar::random
}
