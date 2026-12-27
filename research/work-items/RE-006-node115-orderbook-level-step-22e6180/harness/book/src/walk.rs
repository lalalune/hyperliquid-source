//! The levels of one book side as one user sees them.
use crate::l1_map::L1Iter;
use crate::level::{Level, LevelView};
use crate::order::{Book, User};
use hl_re006_ob_ext::Side;
use std::num::NonZeroI64;

/// Best price first.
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
