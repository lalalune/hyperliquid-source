//! One value per book side, and the walk of a user's own orders on a pair of sides.
//!
//! These share a module because the target needs `UserLevels::next` inlined into `map_mut` and
//! `take_own` before link, and a call to it from `take_level`.
use crate::l1_map::L1Iter;
use crate::level::{Level, LevelView};
use crate::order::{Book, User};
use crate::own_orders::take_level;
use hl_re006_ob_ext::Side;
use std::iter::Peekable;
use std::num::{NonZeroI64, NonZeroU64};

pub struct Pair<T>(pub [T; 2]);
impl<T> Pair<T> {
    #[inline(never)]
    pub(crate) fn map_mut<U>(&mut self, f: &impl Fn(Side, &mut T) -> U) -> Pair<U> {
        let a = f(Side::A, &mut self.0[0]);
        let b = f(Side::B, &mut self.0[1]);
        Pair([a, b])
    }
}
impl<T> std::ops::Index<Side> for Pair<T> {
    type Output = T;
    #[inline]
    fn index(&self, s: Side) -> &T { match s { Side::A => &self.0[0], Side::B => &self.0[1] } }
}
impl<T> std::ops::IndexMut<Side> for Pair<T> {
    #[inline]
    fn index_mut(&mut self, s: Side) -> &mut T { match s { Side::A => &mut self.0[0], Side::B => &mut self.0[1] } }
}
/// The levels of one book side as a user sees them, best price first.
pub(crate) struct UserLevels<'a> {
    levels: L1Iter<'a, NonZeroI64, Level>,
    book: &'a Book,
    user: User,
}
impl Iterator for UserLevels<'_> {
    type Item = LevelView;
    fn next(&mut self) -> Option<LevelView> {
        let (px, level) = self.levels.next()?;
        let px = px.unsigned_abs();
        Some(level.view(self.user, px, &self.book.slab))
    }
}
impl Book {
    #[inline]
    pub(crate) fn user_levels(&self, side: Side, user: User) -> UserLevels<'_> {
        UserLevels { levels: self.sides.get(side).iter(), book: self, user }
    }
}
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
