//! Compared bodies: the scope closure inside `Lock::read_whole` and `Lock::read_parts`, instantiated by `r_<address>`.
use crate::{lock::*, model::*};
use sampler::{Address, AuctionStatus};
use std::sync::Arc;

#[inline(never)]
pub fn r_2a56b40(id: &Id, lock: &Lock<State>, kind: Kind, site: &Site) -> Option<AuctionStatus> {
    lock.read_parts(id, move |state| {
        let chain = &*state.chain;
        let auction = match kind {
            Kind::First => &chain.first_auction,
            Kind::Neither => return None,
            Kind::Second => &chain.second_auction,
        };
        auction.start.as_ref()?;
        Some(sampler::auction_status(auction, &chain.tokens, &{ chain.time }))
    }, site)
}

#[inline(never)]
pub fn r_2a4dc20(id: &Id, lock: &Lock<State>, query: Query, site: &Site) -> Outcome {
    lock.read_parts(id, move |state| owned_query(query, &*state.chain), site)
}

#[inline(never)]
pub fn r_2a52620(id: &Id, lock: &Lock<State>, outcome: u64, full: bool, site: &Site) -> Found {
    lock.read_whole(id, move |state| texts(outcome, full, &state.chain), site)
}

#[inline(never)]
pub fn r_2a56420(id: &Id, lock: &Lock<State>, user: Option<Address>, site: &Site) -> Box<Info> {
    lock.read_whole(id, move |state| {
        let keep = |_| true;
        Box::new(info(&state.chain, &user.unwrap_or_default(), &keep))
    }, site)
}

#[inline(never)]
pub fn r_4fc92c0(id: &Id, lock: &Lock<Links>, to: &Address, kind: &u64, message: &Vec<u8>, site: &Site) {
    lock.read_whole(id, move |links| {
        let to = *to;
        let frame = Arc::new(encode(kind, 0, message.as_ptr(), message.len()));
        push(links, &to, frame)
    }, site)
}

pub fn keep() {
    std::hint::black_box((
        (r_2a56b40 as *const (), r_2a4dc20 as *const (), r_2a52620 as *const (), r_2a56420 as *const (), r_4fc92c0 as *const ()),
        (hold::<Strings> as *const (), hold::<Info> as *const (), hold::<Box<Info>> as *const ()),
        (hold::<Body> as *const (), hold::<Fault> as *const ()),
    ));
}
