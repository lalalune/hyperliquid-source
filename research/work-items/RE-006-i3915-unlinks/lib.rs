//! RE-006, issue #3915. Native projections for both #115 cancellation finalizers.
//! Rust 1.95 x86_64 only. All names are inferences.
#![allow(dead_code)]
mod display;
use display::{Market, Row};
include!("peer.rs");

// 0x2b8 / 0x2c8. Other event variants are outside this reconstruction.
// Keep the observed inactive payload space outside the two live records.
#[repr(u64)]
pub enum Event<const N: usize> {
    Level(Change) = 2,
    Closed(Closed) = 3,
    Other([u64; N]) = 6,
}
#[repr(C)]
pub struct Change {
    action: Action,
    price: u64,
    asset: usize,
    oid: u64,
    owner: User,
    side: bool,
}
#[repr(u64)]
enum Action {
    Resize(u64, u64) = 2,
    Remove = 3,
}
#[repr(C)]
pub struct Closed {
    marker: u64,
    row: Row,
    builder: Option<Builder>,
    clock: [u32; 3],
    owner: User,
    reason: u8,
}
const _: () = {
    assert!(size_of::<Event<86>>() == 0x2b8 && size_of::<Event<88>>() == 0x2c8);
    assert!(offset_of!(Change, price) == 0x18 && offset_of!(Change, side) == 0x44);
    assert!(size_of::<Row>() == 0xa8 && offset_of!(Closed, reason) == 0x108);
    assert!(offset_of!(Closed, clock) == 0xe8 && offset_of!(Closed, builder) == 0xb0);
};

// The callee owns risk and account state. A consumer receives the arguments
// actually dispatched here, including shares reserved before any partial fill.
pub trait Accounting {
    fn removed(&mut self, owner: User, asset: usize, kind: u64, spot: bool);
    fn release(
        &mut self,
        owner: User,
        asset: usize,
        side: bool,
        price: u64,
        original: u64,
        spot: bool,
    );
    fn underflow(&mut self);
    #[cfg(test)]
    fn grow(&mut self, at: usize);
    #[cfg(test)]
    fn level_phase(&mut self, at: &'static str);
}
// Context is a projection of the native reads. The observer is harness-only.
#[repr(C)]
pub struct Context<'a> {
    before: [u8; 0x60],
    clock: [u32; 3],
    pad: [u8; 0x24],
    spot: Market,
    middle: [u8; 0x7c0 - 0x90 - size_of::<Market>()],
    houses: Vec<House>,
    after: [u8; 0xa58 - 0x7d8],
    window: f64,
    observer: &'a mut dyn Accounting,
}
#[repr(C)]
struct House {
    market: Market,
    other: [u8; 0x510 - size_of::<Market>()],
}
const _: () = {
    assert!(offset_of!(Context, clock) == 0x60 && offset_of!(Context, spot) == 0x90);
    assert!(offset_of!(Context, houses) == 0x7c0 && offset_of!(Context, window) == 0xa58);
};

#[inline(never)]
fn release<const SPOT: bool>(
    ctx: &mut Context,
    owner: User,
    asset: usize,
    side: bool,
    price: u64,
    original: u64,
) {
    ctx.observer
        .release(owner, asset, side, price, original, SPOT);
}
#[inline(never)]
fn uncount<const SPOT: bool>(ctx: &mut Context, user: User, asset: usize, kind: u64) {
    ctx.observer.removed(user, asset, kind, SPOT);
}

#[inline(never)]
fn forget(clients: &mut IndexMap<User, ByClient>, user: User, id: u64) {
    if let Some(index) = clients.get_mut(&user) {
        if let Some(client) = index.by_oid.swap_remove(&id) {
            index.by_client.swap_remove(&client);
        }
    }
}

impl Level {
    // 0x23fea20. Queue timestamps and resting-order creation times are
    // milliseconds. The calendar day is supplied separately in the journal.
    #[inline(never)]
    fn age(&mut self, clock: [u32; 3], orders: &[Slot], window: f64) {
        let now = display::clock_ms(clock);
        let delay = (window * 1000.).round();
        let delay = if delay.is_finite() { delay as u64 } else { 0 };
        let due = |start: u64| start.saturating_add(delay) <= now;
        let mut crossed = false;
        while let Some(i) = self.cursor {
            let Some(Ok(o)) = orders.get(i) else {
                self.cursor = None;
                break;
            };
            if !due(o.order.millis) {
                break;
            }
            self.cursor = o.next;
            crossed = true;
        }
        if crossed {
            self.priority = L1Map::new();
            self.queue.clear();
            return;
        }
        while self
            .queue
            .front()
            .is_some_and(|v| due(display::clock_ms(v.clock)))
        {
            let v = self.queue.pop_front().unwrap();
            let cutoff = Priority(Reverse(v.priority), v.oid);
            if self.priority.remove(&cutoff).is_none() {
                continue;
            }
            while let Some(k) = self.priority.iter().next().map(|(key, _)| *key) {
                if k >= cutoff {
                    break;
                }
                self.priority.remove(&k);
            }
        }
    }

    #[inline(always)]
    fn unlink(&mut self, slots: &mut [Slot], i: usize, o: &Rest) {
        let _ = i64::try_from(o.order.price).expect("price");
        if self.cursor == Some(i) {
            self.cursor = o.next
        }
        if let Some(priority) = o.priority {
            self.priority.remove(&Priority(Reverse(priority), o.oid));
        }
        self.total = self.total.saturating_sub(o.size);
        self.count = self.count.saturating_sub(1);
        if let Some(p) = o.prev {
            slots
                .get_mut(p)
                .and_then(|s| s.as_mut().ok())
                .expect("prev")
                .next = o.next
        } else {
            self.head = o.next
        }
        if let Some(n) = o.next {
            slots
                .get_mut(n)
                .and_then(|s| s.as_mut().ok())
                .expect("next")
                .prev = o.prev
        } else {
            self.tail = o.prev
        }
    }
}

impl Book {
    #[inline(always)]
    fn detach_family(&mut self, user: User, id: u64) {
        if let Some(o) = self.lookup(user, id) {
            for child in o.children.clone() {
                if let Some(c) = self.lookup(user, child) {
                    c.parent = None
                }
            }
        }
        detach(self, user, id);
        if let Some(parent) = self.lookup(user, id).and_then(|o| o.parent.take()) {
            if let Some(p) = self.lookup(user, parent) {
                p.children.retain(|&x| x != id);
            }
        }
    }

    #[inline(always)]
    fn finish<const SPOT: bool, const N: usize>(
        &mut self,
        id: u64,
        user: &User,
        ctx: &mut Context,
        events: &mut Vec<Event<N>>,
        reason: u8,
    ) -> bool {
        self.detach_family(*user, id);
        // The caller has looked up the owner. This is an internal finalizer.
        let conditional = self.users.entry(*user).or_default().triggers.remove(&id);
        let market = if SPOT {
            &ctx.spot
        } else {
            &ctx.houses.get(self.asset / 10000).expect("group").market
        };
        let is_rest = conditional.is_none();
        let (core, original) = if let Some(t) = conditional {
            let row = display::trigger(self, &t, *user, id, market);
            let c = t.core();
            #[cfg(test)]
            if events.len() == events.capacity() {
                ctx.observer.grow(events.len())
            }
            events.push(Event::Closed(Closed {
                marker: 1 << 63,
                row,
                builder: c.builder.clone(),
                clock: ctx.clock,
                owner: *user,
                reason,
            }));
            forget(&mut self.clients, *user, id);
            uncount::<SPOT>(ctx, *user, self.asset, c.kind);
            (t.into_core(), 0)
        } else {
            let Some(i) = self.slots.swap_remove(&id) else {
                return false;
            };
            forget(&mut self.clients, *user, id);
            let Some(Ok(o)) = self.orders.get(i) else {
                return false;
            };
            let side = o.order.side;
            let price = i64::try_from(o.order.price).expect("price");
            let key = if side { price } else { -price };
            let kind = o.order.kind;
            let half = &mut self.halves[side as usize];
            let mut level = in_map(half, &key);
            if let Some(l) = level.as_deref_mut() {
                #[cfg(test)]
                ctx.observer.level_phase("age");
                l.age(ctx.clock, &self.orders, ctx.window)
            }
            let Some(slot @ Ok(_)) = self.orders.get_mut(i) else {
                return false;
            };
            let Ok(o) = std::mem::replace(slot, Err(self.free)) else {
                unreachable!()
            };
            self.count = self.count.saturating_sub(1);
            self.free = i;
            #[cfg(test)]
            if events.len() == events.capacity() {
                ctx.observer.grow(events.len())
            }
            events.push(Event::Level(Change {
                action: Action::Remove,
                price: o.order.price,
                asset: self.asset,
                oid: o.oid,
                owner: o.user,
                side: o.order.side,
            }));
            self.total = self.total.checked_sub(o.size).unwrap_or_else(|| {
                ctx.observer.underflow();
                0
            });
            if let Some(l) = level {
                l.unlink(&mut self.orders, i, &o);
                if l.head.is_none() && l.tail.is_none() {
                    #[cfg(test)]
                    ctx.observer.level_phase("remove");
                    let _removed = half.remove(&key);
                    #[cfg(test)]
                    if _removed.is_some() {
                        ctx.observer.level_phase("drop")
                    }
                }
            }
            let row = display::rest(self, &o, market);
            #[cfg(test)]
            if events.len() == events.capacity() {
                ctx.observer.grow(events.len())
            }
            events.push(Event::Closed(Closed {
                marker: 1 << 63,
                row,
                builder: o.order.builder.clone(),
                clock: ctx.clock,
                owner: *user,
                reason,
            }));
            if self.users.entry(*user).or_default().active.remove(&i) {
                uncount::<SPOT>(ctx, *user, self.asset, kind);
            }
            (o.order, if SPOT { o.size } else { o.original })
        };
        if SPOT || is_rest {
            release::<SPOT>(ctx, *user, self.asset, core.side, core.price, original)
        }
        true
    }
}
impl Trigger {
    fn core(&self) -> &Core {
        match self {
            Self::Trailing(c, _) | Self::Normal(c, _) => c,
        }
    }
    fn into_core(self) -> Core {
        match self {
            Self::Trailing(c, _) | Self::Normal(c, _) => c,
        }
    }
}

#[unsafe(no_mangle)]
pub fn cancel_perp(
    b: &mut Book,
    id: u64,
    user: &User,
    ctx: &mut Context,
    events: &mut Vec<Event<86>>,
    reason: u8,
) -> bool {
    b.finish::<false, 86>(id, user, ctx, events, reason)
}
#[unsafe(no_mangle)]
pub fn cancel_spot(
    b: &mut Book,
    id: u64,
    user: User,
    ctx: &mut Context,
    events: &mut Vec<Event<88>>,
    reason: u8,
) -> bool {
    b.finish::<true, 88>(id, &user, ctx, events, reason)
}

#[cfg(test)]
mod differential;
