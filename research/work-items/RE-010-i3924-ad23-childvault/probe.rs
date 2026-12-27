// RE-010 #3924. Action 13 handler. All names below are inferred.
use resolver::{market, Dex, Error, Market};
#[cfg(not(test))]
use std::hint::black_box;
use std::{collections::BTreeSet, mem::MaybeUninit};

// MIT allocator model from RE-010-node115-zero-set-direct/main.rs, used in
// the unlinked central object only. Synthetic tests use the system allocator.
#[cfg(all(central, not(test)))]
include!("allocator.rs");
#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;

pub type User = [u8; 20];

#[repr(C)]
pub struct Exchange {
    before: [u8; 0x90],
    spot: [u8; 16],
    gap: [u8; 0x7c0 - 0xa0 + if cfg!(recording) { 0xb70 } else { 0 }],
    dexes: Vec<Dex>,
}

#[repr(C)]
pub struct Request {
    children: BTreeSet<User>,
    assets: BTreeSet<u32>,
}

#[repr(u8)]
pub enum Reply {
    Other([u128; 7]) = 0,
    Done = 14,
}

// Keep this call boundary opaque. Only its arguments and return handling
// are in scope. The netting operation itself is outside the matched bodies.
#[cfg(not(test))]
#[inline(never)]
fn net(
    ex: &mut Exchange,
    user: User,
    children: BTreeSet<User>,
    perps: BTreeSet<usize>,
) -> Result<(), Error> {
    black_box((ex, &user, &children, &perps));
    black_box(Ok(()))
}

#[inline]
fn validate<T>(set: &BTreeSet<T>) -> Result<&BTreeSet<T>, Error> {
    // Keep the comparison as a flag. Only values 0 and 1 can reach this test.
    let over = set.len() > 10_000;
    if over as u16 == 1 {
        Err(Error::TooLarge(std::ptr::from_ref(set).cast()))
    } else {
        Ok(set)
    }
}

#[inline]
fn validate_children<T>(set: &BTreeSet<T>) -> Result<&BTreeSet<T>, Error> {
    if set.len().min(10_001) == 10_001 {
        Err(Error::TooLarge(std::ptr::from_ref(set).cast()))
    } else {
        Ok(set)
    }
}

#[inline(never)]
pub fn handle(req: &Request, user: User, ex: &mut Exchange) -> Result<Reply, Error> {
    // On the spot error path the register saved in the payload has not yet
    // loaded this market's index. Never interpret that word as initialized.
    let mut prior = MaybeUninit::uninit();
    let mut perps = BTreeSet::new();
    let rows = validate(&req.assets)?;

    #[cfg(not(plain_iter))]
    let mut iter = rows.iter().fuse();
    #[cfg(plain_iter)]
    let mut iter = rows.iter();

    // The extra nonempty test selects the observed order of loads and
    // conditional jumps in the central build.
    if !cfg!(central) || iter.len() != 0 {
        while iter.len() != 0 {
            let &asset = iter.next().unwrap();
            let idx = match market(asset, &ex.dexes, &ex.spot)? {
                Market::Perp(i) => i,
                Market::Spot(_) => return Err(Error::Spot(prior)),
            };
            let dex = clearinghouses::dex(&ex.dexes, idx);
            if dex.name.is_some() {
                return Err(Error::Named(idx));
            }
            perps.insert(idx);
            prior = MaybeUninit::new(idx);
        }
    }
    net(ex, user, validate_children(&req.children)?.clone(), perps)?;
    Ok(Reply::Done)
}

// A second consumer keeps the set iterator's shared cleanup helper reachable.
#[inline(never)]
pub fn consume(set: BTreeSet<usize>) -> Vec<usize> {
    set.into_iter().collect()
}

#[cfg(not(test))]
fn main() {
    black_box(consume as *const ());
    black_box(handle as *const ());
    black_box(net as *const ());
}

#[cfg(test)]
include!("cases.rs");
