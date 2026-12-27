// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

fn main() {
    l1::anchor_maps();
    let e: &mut l1::spot_meta::Exch = std::hint::black_box(None).unwrap();
    l1::spot_meta::anchor_ev(e);
    std::hint::black_box(
        l1::spot_meta::anchor_ev_compact as fn(&mut l1::spot_meta::ExchCompact),
    );
}
