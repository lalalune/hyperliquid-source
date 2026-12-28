// Instantiate the word-keyed and 256-bit-keyed splits together.
use split_off_u256::{L1Map, Words};
fn main() {
    split_off_u256::roots();
    std::hint::black_box(L1Map::<u64, Words>::split_off as fn(_, _) -> _);
}
