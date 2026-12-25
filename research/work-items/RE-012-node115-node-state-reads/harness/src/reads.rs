//! Compared bodies: the scope closure inside `Lock::compute_read`, instantiated by `r_<address>`.
use crate::{lock::*, lookup, model::*};
use sampler::Address;
use std::{net::Ipv4Addr, sync::Arc};

#[inline(never)]
pub fn r_2a59160(id: &Id, lock: &Lock<Index>, address: &Address, site: &Site) -> Option<Ipv4Addr> {
    lock.compute_read(id, move |state| lookup::host_of(&state.hosts, *address), site)
}
#[inline(never)]
pub fn r_4fc2970(id: &Id, lock: &Lock<Links>, frame: Arc<Vec<u8>>, site: &Site) {
    lock.compute_read(id, move |links| broadcast(links, frame), site)
}

pub fn keep() {
    std::hint::black_box((r_2a59160 as *const (), r_4fc2970 as *const ()));
}
