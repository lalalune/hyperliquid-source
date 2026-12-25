//! Compared bodies: scope closures of node #115 info-api profiled reads 0x2a4ea20 and 0x2a47db0.
use crate::{lock::*, model::*};

#[inline(never)]
pub fn r_2a4ea20(id: &Id, l: &Lock<State>, dex: String, site: &Site) -> Reply<Vec<PerpRow>> {
    l.compute_read_10(id, move |g| {
        sampler::lookup_perp_dex(&g.chain.dexs, &dex)
            .map(|d| collect_2eed380(PerpIter { d0: d, r: 0..d.len, d1: d, d2: d }))
    }, site)
}

#[inline(never)]
pub fn r_2a47db0(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> Reply38 {
    l.compute_read_rwh(id, move |s| {
        sampler::reader_2a47db0(&user, &s.chain.f670, &s.chain.f90)
    }, site)
}

pub fn keep() {
    std::hint::black_box((
        r_2a4ea20 as *const (),
        r_2a47db0 as *const (),
        hold::<Vec<PerpRow>> as *const (),
        hold::<Reply<Vec<PerpRow>>> as *const (),
    ));
}
