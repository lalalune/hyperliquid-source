#![forbid(unsafe_code)]
use oracle_mpcg_l1map::*;
use std::collections::VecDeque;
use std::hint::black_box;

fn mpcg() -> Mpcg {
    Mpcg(L1Map::Small(VecDeque::new()))
}

fn main() {
    let x = black_box(Holder {
        v0: mpcg(), v1: mpcg(), v2: mpcg(), v3: mpcg(),
        v4: mpcg(), v5: mpcg(), v6: mpcg(), v7: mpcg(),
    });
    let _ = black_box(m1::w(&x));
    let _ = black_box(m2::w(&x));
}
