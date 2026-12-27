//! Build device: an iterator that shows every item to a function before it returns it.
//!
//! `item` does nothing, but the unit that collects the rows only learns that when it is linked.
//! Until then LLVM must keep the returned item in memory, which decides the stack slots.

use crate::Row;

pub struct Watched<I>(pub I);

impl<'a, I: Iterator<Item = Row<'a>>> Iterator for Watched<I> {
    type Item = Row<'a>;

    #[inline]
    fn next(&mut self) -> Option<Row<'a>> {
        let next = self.0.next();
        seen::item(&next);
        next
    }
}

mod seen {
    /// Computes a value and drops it: empty code, but too long for rustc to copy it into every unit.
    pub fn item(_: &Option<super::Row>) {
        let _ = [1u32, 2, 3].iter().fold(0, |a, b| a ^ b);
    }
}
