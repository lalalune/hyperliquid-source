#![forbid(unsafe_code)]
use bridge::*;
use std::{collections::BTreeSet, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Record = (Option<Digest>, Option<Address>);
type Prior = Option<Vec<Digest>>;
#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
type Old = (
    l1_map::L1Map<Digest, Block>,
    l1_map::L1Map<Address, Block>,
    Digest,
);
type Members<'a> = &'a BTreeSet<Address>;
const _: () =
    assert!(size_of::<Record>() == 54 && size_of::<Old>() == 96 && size_of::<Status>() == 112);
#[inline(never)]
fn prior(t: &Tracker, h: u64, mut d: Digest) -> Prior {
    black_box((t, h, &mut d));
    black_box(None)
}
// Keep the insertion edge potentially unwinding. This is a call boundary only.
#[inline(never)]
fn insert(
    t: &mut Tracker,
    h: u64,
    d: &mut Digest,
    r: Record,
    b: Block,
    c: &Ctx,
    k: &Members,
) -> Option<Old> {
    black_box((t, h, d, r, b, c, k));
    let callback: fn() -> Option<Old> = black_box(|| None);
    callback()
}
include!("../RE-009-node115-abci-vote-identity/transition.rs");

#[inline(never)]
pub fn record(
    t: &mut Tracker,
    m: &Message,
    flag: u32,
    c: &Ctx,
    k: &Keys,
    l: &Limits,
) -> Result<bool, Status> {
    let (h, digest) = (m.height, m.digest);
    let block = m.block;
    let ok = predicate(k, flag, &m.sig);
    if !t.sealed && h == l.height && ok {
        t.marker = Some(digest);
    }
    let members = &k.tree;
    let signer = recover(k, &m.sig).filter(|a| members.contains(a));
    let mut checked = check(c, &m.sig, c.word).ok();
    if checked.is_none() && signer.is_none() {
        return if ok { Ok(false) } else { Err(Status::Missing) };
    }
    if let Some(_old) = prior(t, h, digest) {
        report(if cfg!(abci) { 11 } else { 10 });
    }
    let found = if let Some(o) = insert(
        t,
        h,
        &mut { digest },
        (checked.take(), signer),
        *block,
        c,
        &members,
    ) {
        if o.2 != digest {
            report(if cfg!(abci) { 11 } else { 10 });
        }
        advance(t, h, &members, l);
        true
    } else {
        false
    };
    Ok(found)
}
fn main() {
    black_box(schedule as *const ());
    black_box(prune as *const ());
    black_box(prior as *const ());
    black_box(insert as *const ());
    #[cfg(not(replay))]
    black_box(advance as *const ());
    black_box(
        record as fn(&mut Tracker, &Message, u32, &Ctx, &Keys, &Limits) -> Result<bool, Status>,
    );
}
