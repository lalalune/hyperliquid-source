//! RE-010 #3924. The stream action caller at 0x27048a0. Object comparison
//! only: unresolved declarations mark the service boundaries.
use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use std::hash::Hasher;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

include!("types.rs");

unsafe extern "Rust" {
    safe fn release(value: &mut Owned);
    safe fn weight(action: &Action) -> u64;
    safe fn success_reply(result: Reply, flag: bool) -> Converted;
    safe fn error_text(error: &ActionError, flag: bool) -> String;
    safe fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply;
}

#[inline(never)]
fn describe(error: &ActionError, flag: bool) -> String {
    error_text(error, flag)
}

#[inline(never)]
fn router(ex: &mut Exchange, user: &User, action: &Action) -> Reply {
    central(ex, user, action)
}

/// The success converter consumes the whole result. Lending it the value
/// instead would keep a tag store that the node does not have.
#[inline]
fn convert(result: Reply, flag: bool) -> Converted {
    match result {
        Ok(_) => success_reply(result, flag),
        Err(error) => Converted::Failed(describe(&error, flag)),
    }
}

impl Exchange {
    /// A nested call leaves the counter and the active byte alone. This
    /// function is not #[inline]: ThinLTO imports it into the iterator's
    /// codegen unit, which fixes how the row is split on the stack.
    fn dispatch(&mut self, user: &User, action: &Action, context: Option<[u8; 32]>) -> Reply {
        if context.is_some() {
            return router(self, user, action);
        }
        self.dispatches = self.dispatches.saturating_add(1);
        self.active = true;
        let reply = router(self, user, action);
        self.active = false;
        reply
    }

    /// Charge four extra units per unit of weight and stamp the block clock.
    /// On overflow the compiled code selects the saturated sum a second time.
    #[inline]
    fn charge(&mut self, user: &User, action: &Action) {
        let extra = weight(action).saturating_mul(4);
        let row = self.usage.entry(UsageKey(user.0)).or_default();
        let (sum, overflow) = row.weight.overflowing_add(extra);
        row.weight = if overflow { row.weight.saturating_add(extra) } else { sum };
        row.charged = self.clock;
    }

    #[inline]
    fn finish(&mut self, result: Reply, flag: bool) -> Converted {
        let reply = convert(result, flag);
        match &mut self.sequence {
            Some(n) => *n = n.saturating_add(1),
            None => self.sequence = Some(1),
        }
        reply
    }

    #[inline]
    fn receipt(&mut self, row: Row) -> Receipt {
        let Row { deadline, action, meta, user, flag, context } = row;
        let result = if deadline.map_or(false, |t| t < self.clock.millis()) {
            self.charge(&user, &action);
            Err(ActionError::Expired)
        } else {
            self.dispatch(&{ user }, &action, context)
        };
        let handled = Handled { reply: self.finish(result, flag), action, user };
        Receipt { handled, meta, context }
    }

    /// The compared function is the IntoIter::fold instance of this extend.
    #[inline(never)]
    pub fn append(&mut self, rows: Vec<Row>, out: &mut Vec<Receipt>) {
        out.extend(rows.into_iter().map(|row| self.receipt(row)));
    }
}

/// Other uses of the map, as in the node. With several callers the raw
/// lookup and or_default stay out of line.
#[inline(never)]
fn other_usage(m: &mut UsageMap, key: UsageKey) {
    m.entry(key).or_default().weight = 5;
    m.entry(UsageKey([3; 20])).or_default().first = 5;
    black_box(m.get(black_box(&key)));
    black_box(m.get_mut(black_box(&key)));
    black_box(m.get_index_of(black_box(&key)));
    black_box(m.get_full(&key));
    black_box(m.insert(key, Usage::default()));
    black_box(m.contains_key(&key));
    black_box(m.swap_remove(&key));
    black_box(m.shift_remove(&key));
}

fn main() {
    let mut ex = black_box(Box::new(Exchange {
        sequence: None,
        _a: [0; 0x40],
        dispatches: 0,
        _b: [0; 8],
        clock: Clock::default(),
        _c: [0; 12],
        active: false,
        _d: [0; 0x968 - 0x79],
        usage: IndexMap::default(),
    }));
    other_usage(&mut ex.usage, UsageKey([1; 20]));
    black_box(&ex.usage);
    let mut out = black_box(Vec::new());
    ex.append(black_box(Vec::new()), &mut out);
    black_box(&out);
    drop(black_box(Err::<Success, _>(ActionError::Expired)));
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Exchange, clock) == 0x60);
    assert!(offset_of!(Exchange, usage) == 0x968);
    assert!(size_of::<Row>() == 0x148);
    assert!(offset_of!(Row, deadline) == 0);
    assert!(offset_of!(Row, action) == 0x10);
    assert!(offset_of!(Row, meta) == 0x100);
    assert!(offset_of!(Row, user) == 0x110);
    assert!(offset_of!(Row, flag) == 0x124);
    assert!(offset_of!(Row, context) == 0x125);
    assert!(size_of::<Converted>() == 0x28);
    assert!(size_of::<Handled>() == 0x130);
    assert!(size_of::<Receipt>() == 0x168);
    assert!(offset_of!(Receipt, meta) == 0x130);
    assert!(offset_of!(Receipt, context) == 0x140);
    assert!(size_of::<Usage>() == 64 && size_of::<Reply>() == 128);
};
