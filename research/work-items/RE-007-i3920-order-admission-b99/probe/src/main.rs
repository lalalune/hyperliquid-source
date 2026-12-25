#![allow(dead_code)]
//! Clean-room rebuild of node 115 0x2753840 and 0x5aed270 (issue 3920, MIT).
use l1::*;
fn main() {
    l1::company::drop_err(std::hint::black_box(L1Error::UnknownPdi));
    std::hint::black_box(Clearinghouse::validate as fn(&Clearinghouse, &User, u64, u64, bool, &St) -> Result<(), L1Error>);
}
