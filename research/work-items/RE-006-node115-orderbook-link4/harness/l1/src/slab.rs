//! `l1/src/slab/slab.rs`: order slab with an intrusive free list.
use crate::order::BookOrder;

/// Slab slot; `Vacant` is the niche value 2 of `prev`.
pub enum Slot {
    Occupied(BookOrder),
    Vacant(usize),
}
const _: [(); 0x110] = [(); std::mem::size_of::<Slot>()];

#[repr(C)]
pub struct Slab {
    pub entries: Vec<Slot>,
    pub len: usize,
    pub next: usize,
}

impl Slab {
    #[inline]
    pub(crate) fn get(&self, key: usize) -> Option<&BookOrder> {
        match self.entries.get(key) {
            Some(Slot::Occupied(o)) => Some(o),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, key: usize) -> Option<&mut BookOrder> {
        match self.entries.get_mut(key) {
            Some(Slot::Occupied(o)) => Some(o),
            _ => None,
        }
    }

    /// Take an order out and push its slot on the free list.
    #[inline]
    pub(crate) fn remove(&mut self, key: usize) -> Option<BookOrder> {
        let slot = self.entries.get_mut(key)?;
        if let Slot::Vacant(_) = slot {
            return None;
        }
        let old = std::mem::replace(slot, Slot::Vacant(self.next));
        self.len = self.len.saturating_sub(1);
        self.next = key;
        match old {
            Slot::Occupied(o) => Some(o),
            Slot::Vacant(_) => None,
        }
    }
}

/// `Book` (0x120 B) as its order queue code reads it. It is defined next to
/// `Slab` so that the generic bodies share one codegen unit, as in the target.
#[repr(C)]
pub struct BookCore {
    _p0: [u8; 0x80],
    pub slab: Slab,
    pub levels: [crate::insert::Levels; 2],
    _p1: [u8; 0x110 - 0xe8],
    pub asset: usize,
    pub total: u64,
}
const _: [(); 0x120] = [(); std::mem::size_of::<BookCore>()];
