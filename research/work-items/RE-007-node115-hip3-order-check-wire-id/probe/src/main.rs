#![allow(dead_code)]
//! Clean-room rebuild of node 115 0x5aed4a0, 0x2753840 and 0x5aed270 (issues 3920 and 3915, MIT).
use l1::*;

type Check<S> = fn(&Clearinghouse, &User, u64, u64, bool, &S) -> Result<(), L1Error>;

fn main() {
    l1::company::drop_err(std::hint::black_box(L1Error::UnknownPdi));
    std::hint::black_box(Clearinghouse::validate::<LargeState> as Check<LargeState>);
    std::hint::black_box(Clearinghouse::validate::<SmallState> as Check<SmallState>);
}
