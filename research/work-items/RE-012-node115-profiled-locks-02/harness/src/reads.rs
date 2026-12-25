//! Compared readers: `r_<address>`, or the scope closure created for the function of that name.
//! Two readers fetch their address between the enabling flag and the first clock value.
use crate::{lock::*, model::*};
use sampler::{Pending, User, admit, listed, verdict};
use std::{hint::black_box, net::Ipv4Addr};

#[inline(never)]
fn r_4fc5780(l: &Lock<Buffered>, site: Site) -> Vec<u8> {
    l.compute_read(|g| g.bytes.clone(), site)
}
/// Both arms call one monomorphized read.
#[inline(never)]
pub fn w_4fc5780(id: &Id, l: &Lock<Buffered>, site: &Site) -> Vec<u8> {
    if !id.1 {
        return r_4fc5780(l, *site);
    }
    let held = black_box(id.0);
    let r = r_4fc5780(l, *site);
    black_box(held);
    r
}
#[inline(never)]
pub fn r_2a5ac50(id: &Id, l: &Lock<Fourfold>, x: &Fourfold, site: &Site) -> bool {
    read(id, l, move |g| *g != *x, site)
}
#[inline(never)]
pub fn r_4fbebe0(id: &Id, l: &Lock<WatchedList>, ip: &Ipv4Addr, site: &Site) -> bool {
    scope(id, move || {
        let lock = l;
        let from = ip;
        let site = *site;
        let allow = lock.enabled;
        let ip = *from;
        lock.timed(allow, &site, move |g| g.get().ips.contains(&ip))
    })
}
#[inline(never)]
pub fn r_4fc72a0(id: &Id, l: &Lock<WatchedFilter>, ip: &Ipv4Addr, site: &Site) -> bool {
    scope(id, move || {
        let lock = l;
        let from = ip;
        let site = *site;
        let allow = lock.enabled;
        let ip = *from;
        lock.timed(allow, &site, move |g| listed(g.get(), ip)).unwrap_or(false)
    })
}
#[inline(never)]
pub fn r_4fbfa10(
    id: &Id, l: &Lock<WatchedFilter>, user: &User, config: &Box<Config>, a: &u64, b: &u64, site: &Site,
) {
    read(id, l, move |g| admit(g.get(), *user, config.flag, a, b), site)
}
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn r_4fbf270(
    id: &Id, l: &Lock<WatchedFilter>, ip: &Ipv4Addr, pending: &mut Pending, user: &User, port: &u32, other: &bool,
    site: &Site,
) -> bool {
    let decide = move |g: &WatchedFilter| match verdict(g.get(), *ip) {
        Some(known) => known,
        None => {
            pending.add(*user, *port);
            *other
        }
    };
    read(id, l, decide, site)
}

pub fn keep() {
    black_box((w_4fc5780 as *const (), r_2a5ac50 as *const (), r_4fbebe0 as *const ()));
    black_box((r_4fc72a0 as *const (), r_4fbfa10 as *const (), r_4fbf270 as *const ()));
}
