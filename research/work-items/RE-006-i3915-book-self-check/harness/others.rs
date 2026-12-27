//! MIT. Stand-ins for functions of the node that are matched elsewhere.
use crate::{book::*, level::*, slots::Slots};
use std::fmt::{self, Debug, Formatter};
use std::hint::black_box;
#[inline(never)]
pub fn best(sides: &Sides, book: &Book) -> [Px; 2] {
    black_box((sides, book));
    black_box([None, None])
}
#[inline(never)]
pub fn top_orders(book: &Book) -> Top {
    black_box(book);
    black_box(None::<Top>).unwrap()
}
#[inline(never)]
pub fn check_level(level: &Level, asset: u64, side: Side, px: i64, orders: &Slab) {
    black_box((level, asset, side, px, orders));
}
#[inline(never)]
pub fn index_of(s: &Slots, k: u64) -> Option<usize> {
    black_box((s, k));
    black_box(None)
}
impl Debug for Book {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Book").field("asset", &black_box(self as *const _)).finish()
    }
}
impl Debug for Top {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SideMap").field(&self.bid).field(&self.ask).finish()
    }
}
impl Debug for Order {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Order").field(&self.owner).finish()
    }
}
