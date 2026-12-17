//! #115 0x2b91f90. The cache belongs to this response, including both
//! iterator loops. Constructor and position helper returns are external.
use account_batch::Context;
use asset::Assets;
use group_cache::Cache;
use lookup_response::{Event, Owner, Stop};
use reserve_fold::Address;
use selection::MarkRow;
use snapshot_response::Account;
use std::{cell::RefCell, convert::Infallible};
use tier_binding::Snapshot;

pub struct Market<'a> {
    pub descriptor: &'a [u8; 16],
    pub direct: &'a [MarkRow],
    pub indirect: &'a [u8],
    pub groups: &'a [&'a [MarkRow]],
    /// Pure input to the later scan. Its evaluation has no side effects.
    pub helper: &'a dyn Fn(u64, &[u8; 60]) -> i64,
}

pub fn response(
    account: Account<'_>,
    market: Market<'_>,
    assets: &Assets<'_>,
    tiers: &Snapshot<'_>,
    owner: &Owner<'_>,
    address: Address,
    constructor: impl FnMut(Address, u64, bool) -> i64,
    report: impl FnMut(Event),
) -> Result<account_response::Response, Stop> {
    let cache = RefCell::new(Cache::new(address));
    let compute = RefCell::new(constructor);
    let words = |key, position: &[u8; 60]| {
        let word = cache
            .borrow_mut()
            .word(key, position, |a, g, flag| {
                Ok::<_, Infallible>(compute.borrow_mut()(a, g, flag))
            })
            .unwrap()
            .expect("collector skips empty positions");
        (word, (market.helper)(key, position))
    };
    let context = Context {
        descriptor: market.descriptor,
        direct: market.direct,
        indirect: market.indirect,
        groups: market.groups,
        words: &words,
    };
    lookup_response::response(account, context, assets, tiers, owner, address, report)
}
