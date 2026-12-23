//! MIT. RE-006, #3915. Read-only level walk for node #115, ELF VA 0x518f240.
//! Adapts the independent level-check-518f240 probe to the layouts used here.
//! Opaque fields preserve offsets only. No chain data or captured code is used.

use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::mem::{offset_of, size_of};

#[repr(C)]
pub struct Order {
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub opaque: [u64; 18],
    pub px: i64,
    pub rest: [u64; 5],
    pub size: u64,
    pub tail: [u64; 5],
}

pub enum Slot {
    Occupied(Order),
    Vacant(usize),
}

impl Order {
    /// Keep the panic site at level.rs:32:54 for the Location comparison.
    #[inline]
    fn unsigned_price(&self) -> u64 {
        fn negative(_: &std::num::TryFromIntError) {
            std::hint::cold_path();
        }
        u64::try_from(self.px).inspect_err(negative).unwrap()
    }
}

/// The stored key compares priority at +8 before the order ID at +0.
/// The map order agrees with the insertion path at 0x4dce5c7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityKey {
    pub priority: u32,
    pub oid: u64,
}

impl Ord for PriorityKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (Reverse(self.priority), self.oid).cmp(&(Reverse(other.priority), other.oid))
    }
}

impl PartialOrd for PriorityKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[repr(C)]
pub struct RingRow {
    pub key: PriorityKey,
    pub opaque: [u64; 2],
}

pub enum PriorityMap {
    Small(VecDeque<(PriorityKey, usize)>),
    Large(BTreeMap<PriorityKey, usize>),
}

enum Iter<'a> {
    Small(vec_deque::Iter<'a, (PriorityKey, usize)>),
    Large(btree_map::Iter<'a, PriorityKey, usize>),
}

impl PriorityMap {
    #[inline]
    fn iter(&self) -> Iter<'_> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a PriorityKey, &'a usize);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, index)| (key, index)),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl DoubleEndedIterator for Iter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next_back().map(|(key, index)| (key, index)),
            Self::Large(rows) => rows.next_back(),
        }
    }
}

#[repr(C)]
pub struct Slab {
    pub entries: Vec<Slot>,
    pub live_count: usize,
    pub next_free: usize,
}

impl Slab {
    #[inline]
    fn get(&self, index: usize) -> Option<&Order> {
        match self.entries.get(index) {
            Some(Slot::Occupied(order)) => Some(order),
            _ => None,
        }
    }
}

#[repr(C)]
pub struct Level {
    pub head: Option<usize>,
    pub tail: Option<usize>,
    pub cursor: Option<usize>,
    pub ring: VecDeque<RingRow>,
    pub priorities: PriorityMap,
    pub total_size: u64,
    pub count: usize,
}

const _: () = {
    assert!(size_of::<PriorityKey>() == 16);
    assert!(offset_of!(PriorityKey, priority) == 8);
    assert!(offset_of!(PriorityKey, oid) == 0);
    assert!(size_of::<(PriorityKey, usize)>() == 24);
    assert!(size_of::<RingRow>() == 32);
    assert!(size_of::<Slot>() == 0x110);
    assert!(offset_of!(Order, next) == 0x10);
    assert!(offset_of!(Order, px) == 0xb0);
    assert!(offset_of!(Order, size) == 0xe0);
    assert!(size_of::<Level>() == 0x80);
    assert!(offset_of!(Level, cursor) == 0x20);
    assert!(offset_of!(Level, ring) == 0x30);
    assert!(offset_of!(Level, priorities) == 0x50);
};

/// Callers pass three unused arguments between level and slab.
/// Both outcomes of each key search rejoin the priority walk.
#[inline(never)]
pub fn check_level(level: &Level, _book: usize, _side: bool, _key: i64, orders: &Slab) {
    for (&key, &index) in level.priorities.iter().rev() {
        if orders.get(index).is_some() {
            let _ = level.ring.iter().any(|row| row.key == key);
        }
    }
    let mut cursor = level.cursor;
    while let Some(index) = cursor {
        let Some(order) = orders.get(index) else {
            break;
        };
        let _ = order.unsigned_price();
        cursor = order.next;
    }
}
