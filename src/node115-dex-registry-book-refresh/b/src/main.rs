// SPDX-License-Identifier: MIT
//! Driver for the node #115 dex-registry wrapper 0x274f9d0 (see refresh.rs).
//! The model lives in the binary crate: #115 calls its from_iter callee
//! directly, which a position-independent rlib would route through the GOT.
#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod refresh;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        refresh::exercise_all(args[1].as_bytes());
    }
}
