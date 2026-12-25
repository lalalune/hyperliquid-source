//! MIT. Adapted from RE-010-node115-rand-shuffle-16-5a8a610 for a 20-byte stride.
use rand::rngs::ThreadRng;
use rand::seq::SliceRandom;

#[unsafe(no_mangle)]
pub fn zz_shuffle(v: &mut [[u8; 20]]) {
    v.shuffle(&mut rand::thread_rng());
}

#[unsafe(no_mangle)]
pub fn zz_keep() -> fn(&mut [[u8; 20]], &mut ThreadRng) {
    std::hint::black_box(<[[u8; 20]] as SliceRandom>::shuffle::<ThreadRng>)
}
