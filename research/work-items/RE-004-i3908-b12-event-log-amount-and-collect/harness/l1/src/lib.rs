#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod err;
pub mod events;
pub mod fast;
pub mod ledger;
pub mod parse;
pub mod smallmap;
pub mod spend;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    events::anchor();
    parse::anchor();
    spend::anchor();
}
