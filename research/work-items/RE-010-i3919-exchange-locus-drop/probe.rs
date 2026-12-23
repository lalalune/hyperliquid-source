#![allow(dead_code)]
extern crate alloc_glue;
use fam_a_decode::{agents, exch, locus, trackers, votes, Address, L1Map, User};
use std::collections::{btree_map, btree_set, BTreeSet};
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Item {
    Perp(u64),
    Spot(u64),
    Token(u64),
    Pdi(u64),
    Other4(u64),
    Other5(u64),
    Other6(u64),
}
type Rows = BTreeSet<Item>;
struct State<S> {
    ctx: agents::Context,
    cls: locus::Clearinghouses,
    scl: S,
    ftr: trackers::FeeTracker,
    ust: exch::SeqMap<User, locus::UstUserState>,
    chn: locus::Chain,
    pdl: bool,
    uar: L1Map<User, Rows>,
    blp: locus::BolePool,
    qus: BTreeSet<Address>,
    ctr: exch::ExchangeCounters,
    uac: exch::SeqMap<User, locus::UacRow>,
    vlt: L1Map<User, locus::VltRow>,
    hcm: votes::Hip3CrossMarginTradingMode,
    pmu: u64,
    msc: exch::LocusMisc,
}
#[no_mangle]
pub static NEXT: fn(&mut btree_set::IntoIter<Item>) -> Option<Item> = btree_set::IntoIter::next;
type Iter = btree_map::IntoIter<User, Rows>;
#[cfg(not(single))]
#[no_mangle]
pub static OUTER: unsafe fn(*mut Iter) = std::ptr::drop_in_place::<Iter>;
fn project<S>(_: fn(&locus::Locus) -> &S) -> *const () {
    const {
        assert!(
            std::mem::size_of::<State<S>>() == 0xba0
                && std::mem::offset_of!(State<S>, uar) == 0x9f8
        );
    }
    std::ptr::drop_in_place::<State<S>> as *const ()
}
#[no_mangle]
pub fn root() -> *const () {
    project(|v| &v.scl)
}
#[no_mangle]
pub static QUS: fn(&mut btree_set::IntoIter<Address>) -> Option<Address> =
    btree_set::IntoIter::next;
#[no_mangle]
pub static MSC: fn(&mut btree_map::IntoIter<User, u64>) -> Option<(User, u64)> =
    btree_map::IntoIter::next;
