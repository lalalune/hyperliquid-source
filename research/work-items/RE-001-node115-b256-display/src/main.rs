use alloy_primitives::B256;
use std::fmt::Display;

fn main() {
    #[cfg(by_ref)]
    std::hint::black_box(<&B256 as Display>::fmt as *const ());
    #[cfg(not(by_ref))]
    std::hint::black_box(<B256 as Display>::fmt as *const ());
}
