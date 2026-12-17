#![forbid(unsafe_code)]
//! Open interest cap check that yields a message.

use std::fmt;
use std::hint::black_box;
use std::panic::Location;

use crate::qty::{quantity_alert, SignedSz, Sz};

#[derive(Clone, Copy)]
pub struct Kind(pub u8);

impl fmt::Display for Kind {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if black_box(self.0) == 0 { "a" } else { "b" })
    }
}

#[repr(C)]
pub struct State {
    pub pad00: [u64; 111],
    pub dex: Option<String>, // +0x378
}

fn display_asset(asset: usize) -> u32 {
    match u16::try_from(asset) {
        Ok(small) if small <= 9_999 => return small.into(),
        _ => {}
    }
    if asset > 99_899_999 {
        return u32::MAX;
    }
    std::hint::cold_path();
    asset as u32 + 100_000
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
struct Shown(usize);

const ALERT_LIMIT: i64 = 0x28f_5c28_f5c2_8f5d;
const CAP_LIMIT: i64 = 0x1999_9999_9999_999a;

/// Target `0x447c620` (420 B).
#[inline(never)]
#[track_caller]
pub fn exceeded_447c620(state: &State, asset: usize, kind: Kind, px: u64, oi: SignedSz, sz: Sz) -> Option<String> {
    let total = oi + sz.signed();
    let ntl = i64::try_from(px).ok().and_then(|px| px.checked_mul(total.0));
    if !ntl.is_some_and(|ntl| ntl < ALERT_LIMIT) && state.dex.is_none() {
        quantity_alert(1, Location::caller());
    }
    if ntl.is_some_and(|ntl| ntl < CAP_LIMIT) {
        return None;
    }
    let asset = display_asset(asset);
    let oi = if ntl.is_none() { 0.0 } else { ntl.unwrap() as f64 / 1_000_000.0 };
    Some(format!("Asset open interest exceeded cap asset={asset} kind={kind}, oi={oi}"))
}

#[inline(never)]
pub fn anchor() {
    black_box(quantity_alert as fn(u32, &'static Location<'static>));
    black_box(exceeded_447c620 as fn(&State, usize, Kind, u64, SignedSz, Sz) -> Option<String>);
    black_box(exceeded_447c620(black_box(&State { pad00: [0; 111], dex: None }), black_box(1), Kind(black_box(1)), black_box(1), SignedSz(black_box(1)), Sz(black_box(2))));
}
