//! One read per node address.
use crate::{lock::*, model::*};
use l1::*;
use std::hint::black_box;

#[inline(never)]
pub fn r_2a40320(id: &Id, l: &Lock<State>, token: u64, site: &Site) -> Option<AnnotationInfo> {
    let read = move |s: &State| {
        let spot = &s.chain.spot;
        let token = spot.listed(token).ok()?;
        spot.info(token).annotation.as_ref().map(annotation_info)
    };
    l.compute_read(id, read, site)
}

/// Taking `questions` before the id is looked up decides which of the two address computations comes last.
#[inline(never)]
pub fn r_2a3ceb0(id: &Id, l: &Lock<State>, outcome: u64, brief: bool, site: &Site) -> OutcomeName {
    let read = move |s: &State| {
        let chain = &*s.chain;
        let questions = &chain.questions;
        let settled = chain.spot.outcomes.settled(outcome).ok();
        let named = if brief { None } else { named(outcome, questions, &chain.spot).ok().flatten() };
        OutcomeName { named, settled }
    };
    l.compute_read(id, read, site)
}

#[inline(never)]
pub fn r_2a3a2c0(id: &Id, l: &Lock<State>, outcome: u64, brief: bool, site: &Site) -> Option<ClosedReply> {
    let read = move |s: &State| {
        let chain = &*s.chain;
        let id = chain.spot.outcomes.settled(outcome).ok()?;
        let info = if brief { None } else { chain.closed.get(id).map(|row| closed_info(id, row)) };
        Some(ClosedReply { info, id })
    };
    l.compute_read(id, read, site)
}

#[inline(never)]
pub fn r_2a40cc0(id: &Id, l: &Lock<State>, token: u64, site: &Site) -> Result<ReserveState, Error> {
    let read = move |s: &State| {
        let chain = &*s.chain;
        let token = chain.spot.listed(token)?;
        chain.lending.reserve(token)?;
        Ok(reserve_state(token, &chain.lending, &chain.spot))
    };
    l.compute_read(id, read, site)
}

/// Open: not equal to the node. See near.py and the README.
#[inline(never)]
pub fn r_2a3f6f0(id: &Id, l: &Lock<State>, name: String, site: &Site) -> Result<(u64, u64), Error> {
    let read = move |s: &State| {
        let outcomes = &s.chain.spot.outcomes;
        let name = valid(name)?;
        deployer(&name, outcomes).map(|user| deployer_limits(&user, outcomes))
    };
    l.compute_read(id, read, site)
}

#[inline(never)]
pub fn r_2a3d9c0(id: &Id, l: &Lock<State>, query: DexUser, site: &Site) -> Result<Vec<Order>, Error> {
    let read = move |s: &State| {
        let dex = valid(query.dex)?;
        let user = query.user;
        orders(&s.chain, &dex, &user, usize::MAX, true)
    };
    l.compute_read(id, read, site)
}

pub fn keep() {
    keep_users();
    black_box(hold::<ClosedReply> as *const ());
    black_box(Lending::row as *const ());
    black_box(r_2a40320 as *const ());
    black_box(r_2a3ceb0 as *const ());
    black_box(r_2a3a2c0 as *const ());
    black_box(r_2a40cc0 as *const ());
    black_box(r_2a3f6f0 as *const ());
    black_box(r_2a3d9c0 as *const ());
}
