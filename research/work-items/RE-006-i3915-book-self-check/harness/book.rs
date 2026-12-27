//! MIT. Self-check of a book: crossed prices, linked order numbers, total size, levels.
use crate::{l1map::L1Map, level::*, others::*, qtys::*, slots::Slots};
use std::num::NonZeroU64;

pub enum Held {
    Plain(Core, u64),
    Other(Core),
}
impl Held {
    #[inline]
    fn core(&self) -> &Core {
        match self {
            Self::Plain(c, _) => c,
            Self::Other(c) => c,
        }
    }
}
/// Orders of one user that do not rest in the book.
#[repr(C)]
pub struct State {
    head: [u64; 4],
    by_id: L1Map<u64, Held>,
    tail: [u64; 3],
}
#[repr(transparent)]
pub struct Sides([L1Map<i64, Level>; 2]);
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Side {
    Bid,
    Ask,
}
#[repr(C)]
pub struct Book {
    by_id: Slots,
    tracker: [u64; 9],
    slab: Slab,
    sides: Sides,
    users: L1Map<Address, State>,
    last: u64,
    asset: u64,
    total: u64,
}
const _: () = {
    assert!(size_of::<Order>() == 0x110);
    assert!(size_of::<Slot>() == 0x110);
    assert!(size_of::<Level>() == 0x80);
    assert!(size_of::<Held>() == 0xd8);
    assert!(size_of::<State>() == 0x58);
    assert!(std::mem::offset_of!(Order, core.links) == 0x30);
    assert!(std::mem::offset_of!(Order, core.px) == 0xb0);
    assert!(std::mem::offset_of!(Order, core.sz) == 0xe0);
    assert!(std::mem::offset_of!(Order, owner) == 0xf8);
    assert!(std::mem::offset_of!(Book, slab) == 0x80);
    assert!(std::mem::offset_of!(Book, sides) == 0xa8);
    assert!(std::mem::offset_of!(Book, users) == 0xe8);
    assert!(std::mem::offset_of!(Book, asset) == 0x110);
};
pub type Px = Option<NonZeroU64>;
/// First resting order of each side. The drop at 0x59474d0 tests no tag, so both orders are present.
pub struct Top {
    pub bid: Order,
    pub ask: Order,
}
impl Book {
    /// Looks an order number up, first in the book, then among the other orders of its owner. The answer is not used.
    #[inline(always)]
    fn probe(&self, owner: Address, id: u64) {
        if self.by_id.get(&id).is_none() {
            if let Some(user) = self.users.get(&owner) {
                let _ = user.by_id.get(&id);
            }
        }
    }
    #[inline(always)]
    fn links(&self, owner: &Address, l: &Links) {
        if let Some(id) = l.b {
            self.probe(*owner, id);
        }
        if let Some(id) = l.a {
            self.probe(*owner, id);
        }
        for &id in &l.children {
            self.probe(*owner, id);
        }
    }
    #[inline]
    fn crossed(&self) {
        let [bid, ask] = best(&self.sides, self).map(|px| px);
        let bbo = (bid, ask);
        if let (Some(bid), Some(ask)) = bbo {
            if bid >= ask {
                panic!("book is crossed book={:?} bbo={:?} top_orders={:?}", self, bbo, top_orders(self));
            }
        }
    }
    fn total(&self) -> Sz {
        let mut total = Sz(0);
        for (_, order) in self.slab.iter() {
            total += order.core.sz;
        }
        total
    }
    #[inline(always)]
    fn sums(&self, half: &L1Map<i64, Level>) {
        for (_, level) in half.iter() {
            let _ = level.total_sz(&self.slab);
        }
    }
    #[inline(always)]
    fn levels(half: &L1Map<i64, Level>, asset: u64, side: Side, orders: &Slab) {
        for (px, level) in half.iter() {
            check_level(level, asset, side, *px, orders)
        }
    }
    #[inline(never)]
    pub fn check(&self, enabled: bool) {
        if !enabled {
            return;
        }
        self.crossed();
        crate::drive::drive(&self.by_id.entries, &|(_, &i): (&u64, &usize)| {
            if let Some(order) = self.slab.get(i) {
                self.links(&order.owner, &order.core.links);
            }
        });
        for (&user, state) in self.users.iter() {
            for (_, held) in state.by_id.iter() {
                self.links(&user, &held.core().links);
            }
        }
        let _ = self.total();
        let (orders, asset) = (&self.slab, self.asset);
        self.sums(&self.sides.0[0]);
        self.sums(&self.sides.0[1]);
        Self::levels(&self.sides.0[0], asset, Side::Bid, orders);
        Self::levels(&self.sides.0[1], asset, Side::Ask, orders);
    }
}
