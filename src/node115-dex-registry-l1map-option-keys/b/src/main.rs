// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
pub mod selector6;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        dex_registry_option_keys::exercise_all(args[1].as_bytes());
    }
}
