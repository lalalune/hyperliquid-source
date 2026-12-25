#![allow(dead_code)]
//! Clean-room rebuild of the node 115 dex_registry name to perp-dex lookup (issue 3920, MIT).

use l1::*;

fn main() {
    l1::company::drop_err(std::hint::black_box(L1Err::UnknownPdi));
    std::hint::black_box(perp_dex_of_name as fn(&Clearinghouses, &str) -> Result<Option<u64>, L1Err>);
}
