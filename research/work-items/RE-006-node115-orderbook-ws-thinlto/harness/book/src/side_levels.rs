//! Per-side walks over the spot books of an outcome asset and its pair.
use crate::order::{flip, Book, User};
use crate::crossing::take_own;
use crate::market::both_sides;
use crate::own_orders::take_level;
use crate::pair::Pair;
use hl_re006_ob_ext::{mirror, MirrorErr, OutcomeMeta, Side};
use std::num::NonZeroU64;

/// The spot `Books` of an exchange layout, behind `OFF` bytes.
#[repr(C)]
pub struct Exchange<const OFF: usize> {
    _p0: [u8; OFF],
    pub spot: Books,
}
pub struct Books(Vec<Book>);
impl std::ops::Index<usize> for Books {
    type Output = Book;
    #[inline]
    fn index(&self, i: usize) -> &Book { &self.0[i] }
}
/// Calls the reconstructed functions with the target's types. It stands in for `0x5af2180`
/// (layout L) and `0x5af3990` (layout M) and does not model their logic.
#[inline]
fn walk<const OFF: usize>(ex: &Exchange<OFF>, assets: &Pair<usize>, user: &User, side: Side, meta: &OutcomeMeta, asset: usize, limit: NonZeroU64, own: &mut Vec<(usize, u64)>) -> Pair<Result<Option<NonZeroU64>, MirrorErr>> {
    let mut its = both_sides(|s| {
        let (book, user) = (&ex.spot[assets[s]], *user);
        let levels = book.sides.get(flip(s)).iter();
        levels.map(move |(px, level)| {
            let px = px.unsigned_abs();
            level.view(user, px, &book.slab)
        }).peekable()
    });
    let best = its.map_mut(&|s, it| match it.peek() {
        None => Ok(None),
        Some(v) => {
            let (taker, px) = (side, v.px);
            if taker == s {
                Ok(Some(px))
            } else {
                let assets = &meta.assets;
                let r = mirror(&meta.outcomes, asset, px, assets);
                match r.as_ref().ok() {
                    Some(m) => Ok(Some(m.1)),
                    None => Err(r.unwrap_err()),
                }
            }
        }
    });
    if best.0[0] == Ok(Some(limit)) { take_level(&mut its[side], assets[side], own); }
    take_own(side, limit, assets[side], its, own);
    best
}
macro_rules! walks { ($($n:ident $o:expr;)*) => { $(
    #[inline(never)]
    pub fn $n(ex: &Exchange<$o>, assets: &Pair<usize>, user: &User, side: Side, meta: &OutcomeMeta, asset: usize, limit: NonZeroU64, own: &mut Vec<(usize, u64)>) -> Pair<Result<Option<NonZeroU64>, MirrorErr>> {
        walk(ex, assets, user, side, meta, asset, limit, own)
    }
)* } }
walks! { walk_l 0x4648; walk_m 0x3ad8; }
