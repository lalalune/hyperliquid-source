use chrono::{NaiveDate, TimeDelta};
use l1_map::{L1Map, add_notional};

#[repr(C)]
pub struct State<const PAD: usize> {
    before: [u64; PAD],
    pub daily_vlms: L1Map<NaiveDate, (u64, u64)>,
}

#[inline(always)]
fn rolling<const PAD: usize>(state: &State<PAD>, date: NaiveDate, n_days: u32) -> u64 {
    let mut total = 0u64;
    for d in 1..=n_days {
        let day = date - TimeDelta::days(d as i64);
        let v = state.daily_vlms.get(&day).map(|r| r.0).unwrap_or(0);
        total = add_notional(total, v);
    }
    total
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "Rust" fn rolling_perp_5b012a0(state: &State<154>, date: NaiveDate, n_days: u32) -> u64 {
    rolling(state, date, n_days)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "Rust" fn rolling_spot_5b015a0(state: &State<95>, date: NaiveDate, n_days: u32) -> u64 {
    rolling(state, date, n_days)
}
