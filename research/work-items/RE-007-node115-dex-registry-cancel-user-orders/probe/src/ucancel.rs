use crate::clearinghouses::{Head, St2};
use crate::tracker::*;

#[repr(C)]
pub struct SpotBooks { pub pad: [u8; 0x210] }
#[repr(C)]
pub struct SpotExtra { pub pad: [u8; 0x40] }
pub struct SpotFill { pub s: String, pub d: Box<dyn core::any::Any>, pub pad: [u8; 0x2c8 - 40] }

#[cfg(not(plain_target))]
pub enum Asset {
    Perp(usize),
    Spot(usize),
}
/// None is the all-dexes target; its tag is the niche value 2.
#[cfg(not(plain_target))]
pub type Target = Option<Asset>;
/// Control: one three-variant enum with the same tags.
#[cfg(plain_target)]
pub enum Target {
    Perp(usize),
    Spot(usize),
    All,
}

pub struct PerpArgs<'a> {
    pub user: User,
    pub asset: Option<usize>,
    pub reason: u8,
    pub flag: bool,
    pub books: &'a mut [u8; 0x188],
    pub tracker: &'a mut Tracker,
    pub st: &'a Head,
    pub fills: &'a mut Vec<Fill>,
}

pub struct SpotArgs<'a> {
    pub user: User,
    pub asset: Option<usize>,
    pub reason: u8,
    pub flag: bool,
    pub books: &'a mut SpotBooks,
    pub extra: &'a mut SpotExtra,
    pub st: &'a Head,
    pub fills: &'a mut Vec<SpotFill>,
}

#[inline(never)]
pub fn cancel_perp(args: PerpArgs<'_>) {
    if core::hint::black_box(args.reason) == 7 {
        panic!();
    }
    core::hint::black_box(args);
}

#[inline(never)]
pub fn cancel_spot(args: SpotArgs<'_>) {
    if core::hint::black_box(args.reason) == 7 {
        panic!();
    }
    core::hint::black_box(args);
}

#[inline(never)]
pub fn finish_perp(fills: Vec<Fill>, dex: usize, st: &mut St2) {
    if core::hint::black_box(dex) == 7 {
        panic!();
    }
    core::hint::black_box((fills, st));
}

#[inline(never)]
pub fn finish_spot(fills: Vec<SpotFill>, st: &mut St2) {
    if core::hint::black_box(fills.len()) == 7 {
        panic!();
    }
    core::hint::black_box((fills, st));
}

#[inline(never)]
pub fn cancel_user_orders(st: &mut St2, user: &User, target: Target, reason: u8, flag: bool) {
    match target {
        #[cfg(not(plain_target))]
        Some(Asset::Perp(asset)) => {
            let dex = asset / 10000;
            let pd = st.pds.get_mut(dex);
            let mut fills = Vec::new();
            cancel_perp(PerpArgs { user: *user, asset: Some(asset), reason, flag, books: &mut pd.pad0, tracker: &mut pd.tracker, st: &st.head, fills: &mut fills });
            finish_perp(fills, dex, st);
        },
        #[cfg(plain_target)]
        Target::Perp(asset) => {
            let dex = asset / 10000;
            let pd = st.pds.get_mut(dex);
            let mut fills = Vec::new();
            cancel_perp(PerpArgs { user: *user, asset: Some(asset), reason, flag, books: &mut pd.pad0, tracker: &mut pd.tracker, st: &st.head, fills: &mut fills });
            finish_perp(fills, dex, st);
        },
        #[cfg(not(plain_target))]
        None => {
            let dexes: Vec<usize> = st.chs.0.iter().map(|ch| ch.idx).collect();
            for dex in dexes {
                #[cfg(not(loop_inline))]
                cancel_dex(st, user, dex, reason, flag);
                #[cfg(loop_inline)]
                {
                    let pd = st.pds.get_mut(dex);
                    let mut fills = Vec::new();
                    cancel_perp(PerpArgs { user: *user, asset: None, reason, flag, books: &mut pd.pad0, tracker: &mut pd.tracker, st: &st.head, fills: &mut fills });
                    finish_perp(fills, dex, st);
                }
            }
            let mut fills = Vec::new();
            cancel_spot(SpotArgs { user: *user, asset: None, reason, flag, books: &mut st.spot_books, extra: &mut st.spot_extra, st: &st.head, fills: &mut fills });
            finish_spot(fills, st);
        },
        #[cfg(plain_target)]
        Target::All => {
            let dexes: Vec<usize> = st.chs.0.iter().map(|ch| ch.idx).collect();
            for dex in dexes {
                #[cfg(not(loop_inline))]
                cancel_dex(st, user, dex, reason, flag);
                #[cfg(loop_inline)]
                {
                    let pd = st.pds.get_mut(dex);
                    let mut fills = Vec::new();
                    cancel_perp(PerpArgs { user: *user, asset: None, reason, flag, books: &mut pd.pad0, tracker: &mut pd.tracker, st: &st.head, fills: &mut fills });
                    finish_perp(fills, dex, st);
                }
            }
            let mut fills = Vec::new();
            cancel_spot(SpotArgs { user: *user, asset: None, reason, flag, books: &mut st.spot_books, extra: &mut st.spot_extra, st: &st.head, fills: &mut fills });
            finish_spot(fills, st);
        },
        #[cfg(not(plain_target))]
        Some(Asset::Spot(asset)) => {
            let mut fills = Vec::new();
            cancel_spot(SpotArgs { user: *user, asset: Some(asset), reason, flag, books: &mut st.spot_books, extra: &mut st.spot_extra, st: &st.head, fills: &mut fills });
            finish_spot(fills, st);
        },
        #[cfg(plain_target)]
        Target::Spot(asset) => {
            let mut fills = Vec::new();
            cancel_spot(SpotArgs { user: *user, asset: Some(asset), reason, flag, books: &mut st.spot_books, extra: &mut st.spot_extra, st: &st.head, fills: &mut fills });
            finish_spot(fills, st);
        },
    }
}

fn cancel_dex(st: &mut St2, user: &User, dex: usize, reason: u8, flag: bool) {
    let pd = st.pds.get_mut(dex);
    let mut fills = Vec::new();
    cancel_perp(PerpArgs { user: *user, asset: None, reason, flag, books: &mut pd.pad0, tracker: &mut pd.tracker, st: &st.head, fills: &mut fills });
    finish_perp(fills, dex, st);
}

/// The all-dexes target value used by the probe entry point.
pub fn all_target() -> Target {
    #[cfg(not(plain_target))]
    return None;
    #[cfg(plain_target)]
    return Target::All;
}
