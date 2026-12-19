//! RE-010 probe (MIT): rand 0.8.5 <[T] as SliceRandom>::shuffle with ThreadRng for a 16-byte element,
//! node #115 0x5a8a610. (u64, u64) is a layout stand-in for the element type. zz_keep takes the
//! address of the shuffle instance so LLVM keeps its &mut ThreadRng argument (no argument promotion).
use rand::rngs::ThreadRng;
use rand::seq::SliceRandom;

#[unsafe(no_mangle)]
pub fn zz_shuffle(v: &mut [(u64, u64)]) {
    v.shuffle(&mut rand::thread_rng());
}

#[unsafe(no_mangle)]
pub fn zz_keep() -> fn(&mut [(u64, u64)], &mut ThreadRng) {
    std::hint::black_box(<[(u64, u64)] as SliceRandom>::shuffle::<ThreadRng>)
}
