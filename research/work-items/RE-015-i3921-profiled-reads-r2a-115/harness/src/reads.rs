//! One read per node address, all through one lock shape.
use crate::{lock::*, model::*, portfolio::portfolio};
use sampler::{ActionError, Address};

#[inline(never)]
pub fn r_2a3bf20(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> RateLimit {
    let read = move |s: &Guard<'_, State>| {
        let Limit { volume, used, cap, surplus, .. } = limit(&s.chain, &user);
        RateLimit { volume: volume as f64 / 100.0, used, cap, surplus }
    };
    l.read(id, read, site)
}

/// The copy of the user ends with the lookup.
#[inline(always)]
fn sub_rows(s: &State, user: Address) -> (&Chain, Option<&Vec<SubRow>>) {
    let chain = &*s.chain;
    (chain, find(&chain.sub_accounts, &user))
}
#[inline(always)]
fn sub_accounts(s: &State, user: Address) -> Option<Vec<SubAccount>> {
    let (chain, rows) = sub_rows(s, user);
    rows.map(|rows| rows.iter().map(|row| sub_account(chain, row)).collect())
}
#[inline(never)]
pub fn r_2a35de0(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> Result<Option<Vec<SubAccount>>, ActionError> {
    l.read(id, move |s: &Guard<'_, State>| Ok(sub_accounts(s, user)), site)
}

#[inline(never)]
pub fn r_2a391b0(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> Portfolio {
    l.read(id, move |s: &Guard<'_, State>| portfolio(user, s), site)
}

/// The lookup and the rows share one slot for the market.
#[inline(always)]
fn market_rows(chain: &Chain, market: usize) -> Option<L1Map<Address, [u64; 2]>> {
    let row = chain.positions.get(&market)?;
    Some(rows(&row.users, &market, &chain.markets))
}
/// Open: equal in length, unwind program and exception table; one store of the reply stands two instructions early.
#[inline(always)]
fn positions(chain: &Chain, market: usize) -> Option<L1Map<Address, [u64; 2]>> {
    chain.markets.check(market).ok()?;
    market_rows(chain, market)
}
#[inline(never)]
pub fn r_2a37270(id: &Id, l: &Lock<State>, market: usize, site: &Site) -> Option<L1Map<Address, [u64; 2]>> {
    l.read(id, move |s: &Guard<'_, State>| positions(&s.chain, market), site)
}

fn question(all: &indexmap::IndexMap<u64, sampler::Question>, id: u64) -> Option<sampler::Description> {
    all.get(&id).map(|q| sampler::describe(q, id))
}
/// Open: a different length. The node has both table lookups and the question's record inside the closure.
#[inline(always)]
fn outcome(s: &State, id: u64, bare: bool) -> Option<OutcomeReply> {
    let chain = &*s.chain;
    if chain.outcomes.check(id).is_err() {
        return None;
    }
    let question = if bare { None } else { question(&chain.questions, id) };
    Some(OutcomeReply { question, id })
}
#[inline(never)]
pub fn r_2a3a2c0(id: &Id, l: &Lock<State>, outcome_id: u64, bare: bool, site: &Site) -> Option<OutcomeReply> {
    l.read(id, move |s: &Guard<'_, State>| outcome(s, outcome_id, bare), site)
}

pub fn keep() {
    use std::hint::black_box;
    black_box(r_2a3bf20 as *const ());
    black_box(r_2a35de0 as *const ());
    black_box(r_2a391b0 as *const ());
    black_box(r_2a37270 as *const ());
    black_box(r_2a3a2c0 as *const ());
}
