//! `l1/src/book/book_orders.rs`: remove a resting order from its level queue.
use crate::level::{Level, QueueEnd};
use crate::order::BookOrder;
use crate::priority_map::PriorityKey;
use crate::qty::sub_alert;
use crate::slab::Slab;
use hl_re006_ob_ext::{DiffKind, OrderDiff};

impl Slab {
    /// Remove order `key`; the flag tells whether its level became empty.
    /// Orders outside a level queue pass no `level`.
    #[inline(never)]
    fn unlink_order<E: From<OrderDiff> + QueueEnd>(
        &mut self, key: usize, asset: usize, events: &mut Vec<E>, total: &mut u64,
        level: Option<&mut Level>,
    ) -> Option<(BookOrder, bool)> {
        let node = self.remove(key)?;
        let o = &node.order;
        events.push(E::from(OrderDiff {
            kind: DiffKind::Remove,
            user: o.user,
            oid: o.oid,
            side: o.side,
            limit_px: o.limit_px,
            asset,
        }));
        sub_alert(total, o.sz);
        let empty = if let Some(level) = level {
            let _ = u64::try_from(o.limit_px).unwrap();
            if level.first_normal == Some(key) {
                level.first_normal = node.next;
            }
            if let Some(p) = o.priority {
                level.priorities.remove(&PriorityKey::new(o.oid, p));
            }
            level.total_sz = level.total_sz.saturating_sub(o.sz);
            level.count = level.count.saturating_sub(1);
            match node.prev {
                Some(p) => self.get_mut(p).unwrap().next = node.next,
                None => level.head = node.next,
            }
            match node.next {
                Some(n) => self.get_mut(n).unwrap().prev = node.prev,
                None => level.tail = node.prev,
            }
            E::vacant(&level.head) && E::vacant(&level.tail)
        } else {
            false
        };
        Some((node, empty))
    }

    /// Direct caller: keeps the target body internal (no `sret` return copy).
    #[inline(never)]
    pub(crate) fn unlink_order_caller<E: From<OrderDiff> + QueueEnd>(
        &mut self, key: usize, asset: usize, events: &mut Vec<E>, total: &mut u64,
        level: Option<&mut Level>,
    ) -> Option<(BookOrder, bool)> {
        self.unlink_order(key, asset, events, total, level)
    }

    /// Second owner of an `Order` in this unit: its drop glue then stays a
    /// separate function, as in the target.
    #[inline(never)]
    pub(crate) fn take_order<E: From<u64>>(&mut self, key: usize, oids: &mut Vec<E>) -> Option<(BookOrder, bool)> {
        let BookOrder { prev, next, order } = self.remove(key)?;
        oids.push(E::from(order.oid));
        Some((BookOrder { prev, next, order }, oids.len() > 3))
    }
}
