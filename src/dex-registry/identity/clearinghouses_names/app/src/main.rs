//! Link root: installs the jemalloc global allocator used by node #115 and keeps the
//! reconstructed functions reachable. Nothing here is compared with the target.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use dexreg_ext as ext;
use dexreg_l1::clearinghouses as ch;
use std::hint::black_box;

fn main() {
    let chs = ext::Clearinghouses(Vec::new());
    let coin = black_box(String::from("xyz:ABC"));
    let addr = black_box([0u8; 20]);
    let mut slot = ext::L1Err::Last;
    ch::validate_name(&mut slot, &coin);
    black_box(&slot);
    let _ = black_box(ch::get_by_name(black_box(&chs), &coin).is_ok());
    let _ = black_box(ch::get_by_coin(black_box(&chs), &coin).is_ok());
    let _ = black_box(ch::check_one_dex_per_deployer(black_box(&chs), &addr).is_ok());
    let _ = black_box(ch::colon_position(&coin));
}
