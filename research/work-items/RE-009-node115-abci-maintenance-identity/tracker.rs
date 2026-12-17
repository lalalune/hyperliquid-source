#![forbid(unsafe_code)]
use bridge::*;
use std::{collections::BTreeSet, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Record = (Option<Digest>, Option<Address>);
type Prior = Option<Vec<Digest>>;
#[allow(dead_code)]
enum Set<T> {
    Rows(Vec<T>, u64),
    Ordered(BTreeSet<T>),
}
type Old = (Set<Digest>, Set<Address>, Digest);
type Members<'a> = &'a BTreeSet<Address>;
const _: () =
    assert!(size_of::<Record>() == 54 && size_of::<Old>() == 96 && size_of::<Status>() == 112);
#[inline(never)]
fn prior(t: &Tracker, h: u64, mut d: Digest) -> Prior {
    black_box((t, h, &mut d));
    black_box(None)
}
#[inline(never)]
fn insert(
    t: &mut Tracker,
    h: u64,
    mut d: Digest,
    r: Record,
    b: Block,
    c: &Ctx,
    k: &Members,
) -> Option<Old> {
    black_box((t, h, &mut d, r, b, c, k));
    black_box(None)
}
#[cfg(replay)]
static CONFIG: std::sync::LazyLock<String> = std::sync::LazyLock::new(bridge::init);
#[cfg(replay)]
#[track_caller]
#[inline(never)]
fn schedule(pending: &mut [u64; 4], height: u64, clock: &[u64; 2]) {
    black_box((pending, height, clock, std::panic::Location::caller()));
}
#[cfg(replay)]
#[track_caller]
#[inline(never)]
fn prune(t: &mut Tracker, cutoff: u64, k: &Members, mode: bool) -> Vec<u64> {
    black_box((t, cutoff, k, mode, std::panic::Location::caller()));
    black_box(Vec::new())
}
#[cfg(replay)]
#[inline(always)]
fn advance(t: &mut Tracker, h: u64, k: &Members, l: &Limits) {
    t.watermark = t.watermark.max(h);
    std::sync::LazyLock::force(&CONFIG);
    schedule(&mut t.pending, h, &l.clock);
    if l.height == h {
        t.sealed = true;
        t.marker = None;
    }
    prune(t, h.saturating_sub(50_000), k, false);
}
#[cfg(not(replay))]
#[inline(never)]
fn advance(t: &mut Tracker, h: u64, k: &Members, l: &Limits) {
    black_box((t, h, k, l));
}
#[inline(never)]
pub fn record(
    t: &mut Tracker,
    m: &Message,
    flag: u32,
    c: &Ctx,
    k: &Keys,
    l: &Limits,
) -> Result<bool, Status> {
    let h = m.height;
    let digest = m.digest;
    let block = m.block;
    let ok = predicate(k, flag, &m.sig);
    if !t.sealed && h == l.height && ok {
        t.marker = Some(digest);
    }
    let members = &k.tree;
    let signer = recover(k, &m.sig).filter(|a| members.contains(a));
    let checked = check(c, &m.sig, c.word).ok();
    if checked.is_none() && signer.is_none() {
        return if ok { Ok(false) } else { Err(Status::Missing) };
    }
    if let Some(_old) = prior(t, h, digest) {
        report(if cfg!(abci) { 11 } else { 10 });
    }
    let prev = insert(t, h, digest, (checked, signer), *block, c, &members);
    let found = prev.is_some();
    if let Some(o) = prev {
        if o.2 != digest {
            report(if cfg!(abci) { 11 } else { 10 });
        }
        advance(t, h, &members, l);
    }
    Ok(found)
}
fn main() {
    black_box(prior as *const ());
    black_box(insert as *const ());
    #[cfg(not(replay))]
    black_box(advance as *const ());
    black_box(
        record as fn(&mut Tracker, &Message, u32, &Ctx, &Keys, &Limits) -> Result<bool, Status>,
    );
}
