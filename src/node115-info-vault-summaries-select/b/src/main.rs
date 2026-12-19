// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        vault_summaries_select::exercise(args[1].as_bytes());
    }
}
