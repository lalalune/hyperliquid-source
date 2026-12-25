// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#[cfg(test)]
pub mod selection;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        dex_registry_filter_keys::exercise_all(args[1].as_bytes());
    }
}
