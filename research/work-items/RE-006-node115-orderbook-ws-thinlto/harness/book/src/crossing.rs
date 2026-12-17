//! The crossing part of one side.
use crate::level::LevelView;
use crate::own_orders::take_level;
use crate::pair::Pair;
use hl_re006_ob_ext::Side;
use std::iter::Peekable;
use std::num::NonZeroU64;

#[inline]
fn crosses(side: Side, px: NonZeroU64, limit: NonZeroU64) -> bool {
    px == limit || (px < limit) != (side == Side::B)
}
/// Record the user's own orders up to the limit, until a level holds another user's size.
#[inline(never)]
pub(crate) fn take_own<I: Iterator<Item = LevelView>>(side: Side, limit: NonZeroU64, asset: usize, mut its: Pair<Peekable<I>>, own: &mut Vec<(usize, u64)>) {
    let it = &mut its[side];
    while let Some(v) = it.peek() {
        if !crosses(side, v.px, limit) { break; }
        let others = v.others_sz;
        take_level(it, asset, own);
        if others != 0 { break; }
    }
}
