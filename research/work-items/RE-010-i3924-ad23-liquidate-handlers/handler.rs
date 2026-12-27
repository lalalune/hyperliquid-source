// SPDX-License-Identifier: MIT
//! Liquidate request handling, independent offline projection of node #115.
//! Trading is a supplied function. No order or settlement engine is included.

mod admission;
use admission::{authorize, Error, Exchange, Key, Map};
#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;
#[cfg(test)]
mod resolver;
use resolver::{prepare, Asset, Prepared};
use std::collections::BTreeSet;

pub enum Request {
    Cross(Option<Map<Key, BTreeSet<u32>>>),
    Isolated(u32),
}

pub struct Action {
    pub user: Key,
    pub default_liquidator: Key,
    pub request: Request,
}

#[repr(u8)]
pub enum Response {
    Opaque([u128; 7]),
    Liquidated([u64; 3]) = 3,
    Last = 14,
}

pub type Reply = Result<Response, Error>;
#[inline(never)]
pub fn liquidate(action: &Action, user: &Key, ctx: &mut Exchange) -> Reply {
    let account = action.user;
    let default_key = action.default_liquidator;
    authorize(&action.default_liquidator, user, ctx)?;
    let request = &action.request;
    let (isolated, normalized) = match request {
        Request::Isolated(wire) => {
            let id = match resolver::asset(*wire, &ctx.dexes, &ctx.spot)? {
                Asset::Perp(n) => n,
                Asset::Spot(n) => return Err(Error::Spot(std::mem::MaybeUninit::new(n))),
            };
            let dex = clearinghouses::dex(&ctx.dexes, id as usize);
            if dex.marker.is_some() {
                return Err(Error::DexRejected(id));
            }
            (Some(id), Map::empty())
        }
        Request::Cross(None) => (None, Map::empty()),
        Request::Cross(Some(rows)) => {
            let mut groups = Map::empty();
            let rows = validate_rows(rows)?;
            // The extra word copied with TooMany is a carried register.
            // Preserve where initialized, never decode it as an error value.
            let mut previous_group = std::mem::MaybeUninit::uninit();
            for (&key, assets) in rows.iter() {
                let vaults = &ctx.vaults;
                let mut perp = BTreeSet::new();
                if assets.len() > 10_000 {
                    return Err(Error::TooMany(previous_group));
                }
                previous_group = std::mem::MaybeUninit::new(std::ptr::from_ref(assets).cast());
                // Spot can precede the first successful normalization.
                let mut prior = std::mem::MaybeUninit::uninit();
                let mut iter = assets.iter().fuse();
                while iter.len() != 0 {
                    let &asset = iter.next().unwrap();

                    let id = match resolver::asset(asset, &ctx.dexes, &ctx.spot)? {
                        Asset::Perp(n) => n,
                        Asset::Spot(_) => return Err(Error::Spot(prior)),
                    };
                    let dex = clearinghouses::dex(&ctx.dexes, id as usize);
                    if dex.marker.is_some() {
                        return Err(Error::DexRejected(id));
                    }

                    prior = std::mem::MaybeUninit::new(id);
                    perp.insert(id);
                }
                admission::other(&key, user, ctx, vaults)?;
                groups.upsert(&key, perp);
            }
            (None, groups)
        }
    };
    let plan = prepare(default_key, normalized)?;
    trade(ctx, account, 0, isolated, &plan).map(Response::Liquidated)
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Request>() == 32);
    assert!(offset_of!(Action, request) == 0);
    assert!(offset_of!(Action, user) == 32);
    assert!(offset_of!(Action, default_liquidator) == 52);
    assert!(size_of::<(Key, BTreeSet<u32>)>() == 48);
    assert!(size_of::<Prepared>() == 80);

    assert!(offset_of!(Prepared, by_asset) == 24);
    assert!(offset_of!(Prepared, default) == 56);
    assert!(size_of::<Reply>() == 128);
};

#[cfg(test)]
mod replay;

#[inline(never)]
fn trade(
    ctx: &mut Exchange,
    account: Key,
    flag: usize,
    iso: Option<u64>,
    plan: &Prepared,
) -> Result<[u64; 3], Error> {
    #[cfg(test)]
    return replay::downstream(ctx, &account, flag, iso, plan);
    #[cfg(not(test))]
    {
        std::hint::black_box((ctx, &account, flag, iso, plan));
        assert!(std::hint::black_box(true));
        std::hint::black_box(Ok([0; 3]))
    }
}

// Same allocator projection as the plan probe, only for unlinked Rust objects.
#[cfg(not(test))]
include!("allocator.rs");

#[inline(never)]
pub fn consume(set: BTreeSet<u64>) -> Vec<u64> {
    set.into_iter().collect()
}

#[cfg(not(test))]
fn main() {
    std::hint::black_box(liquidate as *const ());
    std::hint::black_box(trade as *const ());
    std::hint::black_box(consume as *const ());
}

#[inline]
fn validate_rows<T: Ord, U>(r: &Map<T, U>) -> Result<&Map<T, U>, Error> {
    let over = r.len() > 10_000;
    if over as u16 == 1 {
        Err(Error::TooMany(std::mem::MaybeUninit::new(
            std::ptr::from_ref(r).cast(),
        )))
    } else {
        Ok(r)
    }
}
