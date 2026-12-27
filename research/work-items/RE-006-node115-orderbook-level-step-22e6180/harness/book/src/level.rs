//! Price level and its per-user view.
use crate::order::{BookOrder, Slab, User};
use std::num::NonZeroU64;
use std::panic::Location;

#[repr(C)]
pub struct Level {
    pub head: Option<usize>,
    _p: [u64; 14],
}
/// One level as a user sees it (0x30 B).
pub struct LevelView {
    /// Order ids of the user.
    pub own: Vec<u64>,
    pub sum: LevelSum,
}
pub struct LevelSum {
    pub px: NonZeroU64,
    /// Size of all other users.
    pub others_sz: u64,
    pub own_sz: u64,
}
impl std::ops::Deref for LevelView { type Target = LevelSum; #[inline] fn deref(&self) -> &LevelSum { &self.sum } }
/// `dst += b`; an overflow is reported and saturates.
#[inline]
fn add_alert(dst: &mut u64, b: u64) {
    *dst = match dst.checked_add(b) {
        Some(v) => v,
        None => {
            hl_re006_ob_ext::bug_log(0, Location::caller());
            dst.saturating_add(b)
        }
    };
}
/// Queue order of one level.
pub struct LevelOrders<'a> {
    at: Option<usize>,
    slab: &'a Slab<BookOrder>,
}
impl<'a> Iterator for LevelOrders<'a> {
    type Item = &'a BookOrder;
    #[inline]
    fn next(&mut self) -> Option<&'a BookOrder> {
        let o = self.slab.get(self.at?)?;
        self.at = o.next;
        Some(o)
    }
}
impl Level {
    #[inline]
    pub fn orders<'a>(&self, slab: &'a Slab<BookOrder>) -> LevelOrders<'a> {
        LevelOrders { at: self.head, slab }
    }
    #[inline(never)]
    pub(crate) fn view(&self, user: User, px: NonZeroU64, slab: &Slab<BookOrder>) -> LevelView {
        let mut own = Vec::new();
        let mut others_sz = 0;
        let mut own_sz = 0;
        for o in self.orders(slab) {
            let sz = o.sz;
            if o.is_of(user) {
                own.push(o.oid);
                add_alert(&mut own_sz, sz);
            } else {
                add_alert(&mut others_sz, sz);
            }
        }
        LevelView { own, sum: LevelSum { px, others_sz, own_sz } }
    }
}
