//! Stand-in for the reader 0x4205370: its arguments are observed, its body is not rebuilt here.
use ledger::*;
use std::hint::black_box;
#[inline(never)]
pub fn perp_row(state: &PerpState, time: Time, user: User, a: &u64, positions: &[u64; 6], b: &u64) -> Option<Row> {
    let t = black_box(time); let u = black_box(user);
    black_box((state, a, positions, b));
    if t.0[0] == 5 { panic!("time") }
    if u.0[0] == 9 { return None; }
    black_box(None)
}
