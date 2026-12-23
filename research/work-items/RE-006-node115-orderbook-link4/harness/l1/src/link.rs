//! `l1/src/book/book_orders.rs`: put a resting order into its level queue.
use crate::level::{Level, LinkStep};
use crate::order::BookOrder;
use crate::qty::add_alert;
use crate::slab::{Slab, Slot};
use hl_re006_ob_ext::{DiffKind, OrderDiff};

impl Slab {
    /// Insert `order` ahead of the order in slot `before`, or at the tail when
    /// that is `None` or names no live order. Returns the new slot.
    #[inline(never)]
    pub(crate) fn link<E: From<OrderDiff> + LinkStep>(
        &mut self, mut order: BookOrder, asset: usize, events: &mut Vec<E>, total: &mut u64,
        level: &mut Level, before: Option<usize>,
    ) -> usize {
        let sz = order.order.sz;
        E::grow(total, sz);
        let (before_oid, prev, next) = match before {
            Some(i) => match self.get(i) {
                Some(o) => (Some(o.order.oid), o.prev, E::at(i)),
                None => (None, level.tail, None),
            },
            None => (None, level.tail, None),
        };
        events.push(E::from(OrderDiff {
            kind: DiffKind::New { before: before_oid, sz },
            user: order.order.user,
            oid: order.order.oid,
            side: order.order.side,
            limit_px: order.order.limit_px,
            asset,
        }));
        order.prev = prev;
        order.next = next;
        let key = self.insert_node::<E>(order);
        match next {
            Some(n) => self.get_mut(n).unwrap().prev = Some(key),
            None => level.tail = Some(key),
        }
        if prev.is_none() {
            level.head = Some(key);
        } else if let Some(p) = prev {
            self.get_mut(p).unwrap().next = Some(key);
        }
        add_alert(&mut level.total_sz, sz);
        level.count = level.count.saturating_add(1);
        key
    }

    /// Fill the first free slot, or append one. Generic only so that it is
    /// instantiated next to its single caller.
    fn insert_node<E>(&mut self, val: BookOrder) -> usize {
        let key = self.next;
        self.len = self.len.saturating_add(1);
        if key == self.entries.len() {
            self.entries.push(Slot::Occupied(val));
            self.next = key + 1;
        } else {
            match self.entries.get(key) {
                Some(&Slot::Vacant(next)) => self.next = next,
                _ => panic!("expected vacant entry {}", key),
            }
            self.entries[key] = Slot::Occupied(val);
        }
        key
    }
}
