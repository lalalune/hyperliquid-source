use p19_lib::*;

#[inline(never)]
pub fn run() {
    go!((W1a, T24) (W1a, T16) (W1a, u64) (W1b, T24) (W1b, T16) (W1b, u64) (W1c, T24) (W1c, T16) (W1c, u64) (W1d, T24) (W1d, T16) (W1d, u64));
}
