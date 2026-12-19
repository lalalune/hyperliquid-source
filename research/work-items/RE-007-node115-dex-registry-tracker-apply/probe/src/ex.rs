use crate::err::L1Err;
use crate::clearinghouses::{Clearinghouses, Head, St2};
use crate::perp_dex::PerpDex;
use crate::tracker::*;

#[cfg(not(fee_plain))]
type Fee = core::cell::Cell<u64>;
#[cfg(not(fee_plain))]
fn fee_get(f: &Fee) -> u64 { f.get() }
/// Control: a plain field the optimizer may read before the lookup drop.
#[cfg(fee_plain)]
type Fee = u64;
#[cfg(fee_plain)]
fn fee_get(f: &Fee) -> u64 { *f }

fn run(pd: &mut PerpDex, head: &Head, chs: &Clearinghouses, fee: &Fee, dex: usize, user: &User, arg: Arg, px: &u64, fills: &mut Vec<Fill>) -> Result<(), L1Err> {
    let ch = chs.get(dex);
    pd.tracker.apply({
        let fee = fee_get(fee);
        let user = *user;
        move |t| work(t, user, arg, px, ch, head, fills, fee)
    })
}

#[inline(never)]
pub fn ex_apply(user: &User, arg: Arg, st: &mut St2) -> Result<(), L1Err> {
    let dex = (arg.asset / 10000) as usize;
    let ch = st.chs.get(dex);
    let _ = st.pds.get(dex);
    let px = ch.oracle.px((arg.asset % 10000) as usize);
    let pd = st.pds.get_mut(dex);
    let mut fills = Vec::new();
    let r = run(pd, &st.head, &st.chs, &st.fee, dex, user, arg, px, &mut fills);
    finish(fills, dex, st);
    r
}

/// Company user (absent under the no_company control): a second L1Err drop in this module keeps its drop glue out of line.
#[cfg(not(no_company))]
#[inline(never)]
pub fn drop_err(e: L1Err) {
    drop(core::hint::black_box(e));
}
