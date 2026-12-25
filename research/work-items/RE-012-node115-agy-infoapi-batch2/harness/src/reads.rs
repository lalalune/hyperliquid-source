// SPDX-License-Identifier: MIT
//! Reconstructed node #115 info-api Batch 2 functions:
//! - 0x2a436e0 (1,670 B): profiled read closure on Lock<State6f0> -> Option<Val48>
//! - 0x2a3af70 (1,838 B): profiled read closure for spotClearinghouseState -> ReplyA8
//! - 0x237b7f0 (  318 B): Vec<Out40>::from_iter mapping &[Dex510]
#![forbid(unsafe_code)]
use crate::{lock::*, model::*};
use std::hint::black_box;

type L = Lock<State>;
type L6 = Lock<State6f0>;

#[inline(never)]
pub fn r_2a436e0(id: &Id, lock: &L6, key: &u64, site: &Site) -> Option<Val48> {
    scope(id, move || {
        lock.compute_read(move |g| reader_24a61a0(g, key).copied(), *site)
    })
}

#[inline(never)]
pub fn r_2a3af70(id: &Id, lock: &L, flag: bool, user: Address, site: &Site) -> ReplyA8 {
    read(id, lock, move |g| reader_spot_chs(user, &g.chain, flag), site)
}

#[inline(never)]
pub fn w_237b7f0(s: &[Dex510], chain: &Chain) -> Vec<sampler::Out40> {
    let mut v = s
        .iter()
        .map(|x| sampler::map_dex_to_out40(x, &chain.f90))
        .collect::<Vec<_>>();
    if black_box(false) {
        v = s
            .iter()
            .map(|x| sampler::map_dex_to_out40(x, &chain.f90))
            .collect();
    }
    v
}

pub fn keep() {
    black_box((
        r_2a436e0 as *const (),
        r_2a3af70 as *const (),
        w_237b7f0 as *const (),
    ));
}
