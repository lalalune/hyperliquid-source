//! `l1/src/book/book/impl_insert_order.rs`: rest an order on its level.
use crate::level::{Level, LinkStep};
use crate::order::BookOrder;
use crate::priority_map::PriorityKey;
use crate::slab::{BookCore, Slab};
use hl_re006_ob_ext::{OrderDiff, Side, Stamp};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::ops::Bound;

/// Price level map of one side (0x20 B). The target's is a custom map
/// (`0x4dc42f0`, `0x4da5f90`); only its call boundary is modelled.
pub struct Levels {
    small: Vec<(i64, Level)>,
    large: Option<Box<BTreeMap<i64, Level>>>,
}
pub enum LevelEntry<'a> {
    Vacant(&'a mut Levels, usize, i64),
    Occupied(&'a mut Vec<(i64, Level)>, usize, i64),
}
impl Levels {
    #[inline(never)]
    pub(crate) fn entry(&mut self, k: i64) -> LevelEntry<'_> {
        black_box(&mut *self);
        match self.small.iter().position(|x| x.0 == k) {
            Some(i) => LevelEntry::Occupied(&mut self.small, i, k),
            None => LevelEntry::Vacant(self, 0, k),
        }
    }
}
impl<'a> LevelEntry<'a> {
    #[inline(never)]
    pub(crate) fn or_default(self) -> &'a mut Level {
        black_box(&self);
        match self {
            LevelEntry::Occupied(v, i, _) => &mut v[i].1,
            LevelEntry::Vacant(l, i, _) => &mut l.small[i].1,
        }
    }
}

impl Level {
    /// Placeholder for `0x518e690`.
    #[inline(never)]
    pub(crate) fn refresh(&mut self, now: &Stamp, f: f64, slab: &mut Slab) {
        black_box((&mut *self, now, f, &mut *slab));
        if f > 7.5 { panic!("x"); }
    }
}

impl BookCore {
    /// Rest `order` on its level and return its slot. An order with a priority
    /// goes ahead of the next larger key; any other order goes to the tail.
    #[inline(never)]
    pub(crate) fn rest<E: From<OrderDiff> + LinkStep>(
        &mut self, order: BookOrder, now: &Stamp, f: f64, events: &mut Vec<E>,
    ) -> usize {
        let px = u64::try_from(order.order.limit_px).unwrap() as i64;
        let asset = self.asset;
        let oid = order.order.oid;
        let side = order.order.side;
        let key = if side == Side::B { px } else { -px };
        let levels = match side {
            Side::A => &mut self.levels[0],
            Side::B => &mut self.levels[1],
        };
        let level = levels.entry(key).or_default();
        level.refresh(now, f, &mut self.slab);
        if let Some(priority) = order.order.priority {
            let key = PriorityKey { priority, oid };
            let before = match level.priorities.range((Bound::Excluded(key), Bound::Unbounded)).next() {
                Some((_, slot)) => Some(*slot),
                None => level.first_normal,
            };
            let slot = self.slab.link(order, asset, events, &mut self.total, level, before);
            level.priorities.insert(key, slot);
            level.ring.push_back((key, *now));
            slot
        } else {
            let slot = self.slab.link(order, asset, events, &mut self.total, level, None);
            level.first_normal.get_or_insert(slot);
            slot
        }
    }
}
