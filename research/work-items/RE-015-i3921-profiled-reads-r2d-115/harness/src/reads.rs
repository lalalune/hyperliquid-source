//! The reads. Each function owns one `scope` closure, whose symbol carries the address of the compared node function.
use crate::{lock::*, model::*};
use sampler::{Address, AuctionStatus, Tables};
use std::{hint::black_box, sync::Arc};

#[inline(never)]
pub fn r_2a41e60(id: &Id, lock: &Lock<State>, user: Address, site: &Site) -> Fees {
    lock.read(id, move |s: &State| fees(&user, &s.chain), site)
}

/// The whole request is moved out of the closure, so what remains of it is released after the read.
#[inline(never)]
pub fn r_2a41780(id: &Id, lock: &Lock<State>, request: Request, site: &Site) {
    lock.read_in_parts(
        id,
        move |s: &State| {
            let chain = &*s.chain;
            let request = request;
            write(request.destination, chain, &request.name, request.flag)
        },
        site,
    )
}

#[derive(Default)]
pub struct Held {
    delegated: f64,
    undelegated: f64,
    pending: f64,
    count: u64,
}

/// Staked amounts of a user in units of the native token; zeros without one.
#[inline(never)]
pub fn r_2a5a490(id: &Id, lock: &Lock<State>, user: Address, site: &Site) -> Held {
    lock.read(
        id,
        move |s: &State| {
            let chain = &*s.chain;
            let Some(native) = chain.native else { return Held::default() };
            let sampler::Summary { delegated, undelegated, pending, count } = sampler::summary(&chain.staking, &{ user });
            let token = chain.spot.token(native);
            Held { delegated: token.amount(delegated), undelegated: token.amount(undelegated), pending: token.amount(pending), count }
        },
        site,
    )
}

/// Open: not equal to the node.
#[inline(never)]
pub fn r_2a59e90(id: &Id, lock: &Lock<Shared>, site: &Site) -> Arc<Tables> {
    lock.read(id, |s: &Shared| s.0.clone(), site)
}

pub struct Deploys {
    states: Vec<DeployState>,
    auction: Option<AuctionStatus>,
}

#[inline(never)]
fn state(spot: &sampler::Spot, chain: &Chain, fees: &[u64; 4], token: usize) -> DeployState {
    black_box((spot as *const sampler::Spot, chain as *const Chain, fees, token));
    assert!(black_box(true));
    black_box(None).unwrap()
}

/// Open: not equal to the node. The filter is a stand-in; only what it captures is read from the node.
#[inline(never)]
pub fn r_2a5b8c0(id: &Id, lock: &Lock<State>, user: Address, site: &Site) -> Deploys {
    lock.read(
        id,
        move |s: &State| {
            let chain = &*s.chain;
            let spot = &chain.spot;
            let fees = &chain.fees;
            let time = chain.time;
            let states = (0..spot.tokens.len())
                .filter(move |&i| spot.token(i).head[..20] == user[..])
                .map(move |i| state(spot, chain, fees, i))
                .collect();
            let auction = match &chain.auction.start {
                None => None,
                Some(_) => Some(sampler::auction_status(&chain.auction, spot, &time)),
            };
            Deploys { states, auction }
        },
        site,
    )
}

pub fn keep() {
    black_box(r_2a41e60 as *const ());
    black_box(r_2a41780 as *const ());
    black_box(r_2a5a490 as *const ());
    black_box(r_2a59e90 as *const ());
    black_box(r_2a5b8c0 as *const ());
}
