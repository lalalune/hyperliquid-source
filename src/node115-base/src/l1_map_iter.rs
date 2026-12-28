//! Borrowed reverse traversal in #115 at 0x2666c80, 0x2666cd0, 0x4e2a4e0 and 0x4e2a530.
use crate::l1_map::Iter;

impl<'a, K, V> DoubleEndedIterator for Iter<'a, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next_back().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next_back(),
        }
    }
}
