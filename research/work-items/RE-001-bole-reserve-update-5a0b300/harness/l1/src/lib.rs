#![forbid(unsafe_code)]
//! Layout probe for the BOLE reserve update of node #115 (RE-001).
pub mod capped;
pub mod pool;
pub mod retry;
pub mod uncapped;

pub fn keep() {
    std::hint::black_box((capped::change as *const (), uncapped::change as *const ()));
    std::hint::black_box((retry::plain as *const (), retry::with as *const ()));
}
