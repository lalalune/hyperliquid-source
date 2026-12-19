use std::collections::BTreeSet;
use crate::err::L1Err;
use crate::clearinghouses::St2;
use crate::tracker::*;

pub struct CancelArgs<'a> {
    pub user: User,
    pub asset: Option<usize>,
    pub flag1: bool,
    pub reason: u8,
    pub books: &'a PerpDexRef,
    pub tracker: &'a crate::tracker::Tracker,
    pub st: &'a St2,
    pub fills: &'a mut Vec<Fill>,
}
pub type PerpDexRef = crate::perp_dex::PerpDex;

#[inline(never)]
pub fn cancel_perp_orders_for_user(args: CancelArgs<'_>) {
    #[cfg(not(cancel_nounwind))]
    if core::hint::black_box(args.reason) == 7 {
        panic!();
    }
    core::hint::black_box(args);
}

#[inline(never)]
pub fn asset_key(st: &St2, dex: &usize, a: u32) -> Result<u64, L1Err> {
    if core::hint::black_box(st.head.pad[1]) == 9 { return Err(L1Err::Last); }
    Ok(*dex as u64 * 10000 + a as u64)
}

#[inline(never)]
pub fn sweep(st: &St2, user: &User, a: usize, key: u64, reason: u8, flag: bool) {
    core::hint::black_box((st, user, a, key, reason, flag));
}

#[inline(never)]
fn cancel_assets(st: &St2, user: &User, dex: usize, assets: Option<Vec<u32>>) -> Result<(), L1Err> {
    #[cfg(not(len_in_arm))]
    if assets.as_ref().is_some_and(|v| v.len() > 10) {
        drop(assets);
        return Err(L1Err::TooManyAssets);
    }
    match assets {
        None => {
            let pd = st.pds.get(dex);
            let mut fills = Vec::new();
            cancel_perp_orders_for_user(CancelArgs { user: *user, asset: None, flag1: true, reason: 0x10, books: pd, tracker: &pd.tracker, st, fills: &mut fills });
            finish(fills, dex, st);
            Ok(())
        }
        Some(v) => {
            #[cfg(len_in_arm)]
            if v.len() > 10 {
                drop(v);
                return Err(L1Err::TooManyAssets);
            }
            let it = v.into_iter();
            if it.len() == 0 {
                return Err(L1Err::TooManyAssets);
            }
            let keys: BTreeSet<u64> = it.map(|a| asset_key(st, &dex, a)).collect::<Result<_, _>>()?;
            for k in keys {
                sweep(st, user, 0, k, 0x10, true);
            }
            Ok(())
        }
    }
}

/// Stand-in for the single caller (0x55b93f0).
#[inline(never)]
pub fn dispatch(st: &St2, user: &User, dex: usize, assets: Option<Vec<u32>>) -> bool {
    cancel_assets(st, user, dex, assets).is_ok()
}

