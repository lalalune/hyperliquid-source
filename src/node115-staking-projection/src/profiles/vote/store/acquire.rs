//! Logical ownership at 0x368c02f..0x368c0b9. Allocation and pointer
//! identity are local to this reconstruction. Keys must be unique.
extern crate alloc;
use alloc::collections::{BTreeMap, VecDeque};

/// The inner key occupies no space. With unique keys there can be at
/// most one pair. An empty epoch can still have pending cleared.
pub struct Epoch<V> {
    pub pending: bool,
    pub pair: Option<V>,
}

impl<V> Default for Epoch<V> {
    fn default() -> Self {
        Self {
            pending: true,
            pair: None,
        }
    }
}

/// Ring rows must be sorted by unsigned epoch in logical order.
pub enum Epochs<V> {
    Ring(VecDeque<(u64, Epoch<V>)>),
    Tree(BTreeMap<u64, Epoch<V>>),
}

impl<V: Default> Epochs<V> {
    /// Acquire both entries only after admission. The outer tree can
    /// shrink even on a hit, while ring promotion requires a miss.
    pub fn acquire(&mut self, epoch: u64) -> (&mut bool, &mut V) {
        if let Self::Tree(rows) = self {
            if rows.len() < 32 {
                *self = Self::Ring(core::mem::take(rows).into_iter().collect());
            }
        }
        let index = match self {
            Self::Tree(_) => None,
            Self::Ring(rows) => match rows.binary_search_by_key(&epoch, |row| row.0) {
                Ok(i) => Some(i),
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (epoch, Epoch::default()));
                    Some(i)
                }
                Err(_) => {
                    *self = Self::Tree(core::mem::take(rows).into_iter().collect());
                    None
                }
            },
        };
        let row = match self {
            Self::Ring(rows) => &mut rows[index.expect("ring position")].1,
            Self::Tree(rows) => rows.entry(epoch).or_default(),
        };
        (&mut row.pending, row.pair.get_or_insert_with(V::default))
    }
}
