//! MIT. Five profiled-lock read closures for Node #115 info-api Batch 1.
use crate::{lock::*, model::*};

type L = Lock<State>;
type LS = Lock<SmallVecState>;

#[inline(never)]
pub fn r_2a4a560(id: &Id, lock: &LS, a: &u64, b: &u64, site: &Site) -> Rows {
    scope(id, move || {
        lock.compute_read(
            move |g| reader_235d840(SliceRange2 { iter: g.iter(), a, b }),
            *site,
        )
    })
}

#[inline(never)]
pub fn r_2a389f0(id: &Id, lock: &L, site: &Site) -> Reply80 {
    scope(id, move || {
        lock.compute_read(|g| reader_2b91db0(&g.chain), *site)
    })
}

#[inline(never)]
pub fn r_2a588d0(id: &Id, lock: &L, site: &Site) -> Rows {
    scope(id, move || {
        lock.compute_read(|g| reader_2ee5920(g.chain.map_1f8.iter()), *site)
    })
}

#[inline(never)]
pub fn r_2a58040(id: &Id, lock: &L, site: &Site) -> Rows {
    scope(id, move || {
        lock.compute_read(
            |g| {
                let chain = &*g.chain;
                reader_2382fa0(MapWithChain {
                    iter: chain.map_1588.iter(),
                    chain,
                })
            },
            *site,
        )
    })
}

#[inline(never)]
pub fn r_2a3c600(id: &Id, lock: &L, site: &Site) -> Reply {
    scope(id, move || {
        lock.compute_read(
            |g| {
                let chain = &*g.chain;
                reader_2cfcc30(MapWithTwoRefs {
                    iter: chain.map_6c8.iter(),
                    f90: &chain.field_90,
                    chain,
                })
            },
            *site,
        )
    })
}

pub fn keep() {
    std::hint::black_box((
        r_2a4a560 as *const (),
        r_2a389f0 as *const (),
        r_2a588d0 as *const (),
        r_2a58040 as *const (),
        r_2a3c600 as *const (),
    ));
}
