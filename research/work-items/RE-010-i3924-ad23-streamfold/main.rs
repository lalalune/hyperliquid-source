//! RE-010 #3924. Recording stream fold at 0x5866cb0. Object comparison
//! only: unresolved declarations mark the service boundaries.
//! Adapted from RE-010-node115-stream-action-caller (MIT).
#![allow(dead_code)]

use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use std::hash::Hasher;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

include!("types.rs");

#[cfg(test)]
include!("fixtures.rs");

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn record(rec: &mut [u8; 0xb70], user: &User, n: u64, hash: &[u8; 32], action: &Action);
    safe fn release(value: &mut Owned);
    safe fn weight(action: &Action) -> u64;
    safe fn success_reply(result: Reply, flag: u8) -> Converted;
    safe fn error_text(error: &ActionError, flag: u8) -> String;
    safe fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply;
}

#[inline(never)]
fn describe(error: &ActionError, flag: u8) -> String {
    error_text(error, flag)
}

#[inline(never)]
fn router(ex: &mut Exchange, user: &User, action: &Action) -> Reply {
    central(ex, user, action)
}

/// Model the observed success pointer by rebuilding the successful variant.
/// The native success converter has no error arm. Its Rust ABI is inferred.
#[inline]
fn convert(result: Reply, flag: u8) -> Converted {
    match result {
        Ok(success) => success_reply(Ok(success), flag),
        Err(error) => Converted::Failed(describe(&error, flag)),
    }
}

impl Exchange {
    /// Only non-nested requests record. On a normal router return, clear
    /// the active marker before forwarding the saved count and context.
    fn dispatch(&mut self, user: &User, action: &Action, context: &Context) -> Reply {
        if context.tag == 1 {
            return router(self, user, action);
        }
        let hash = &context.payload;
        let n = self.dispatches.saturating_add(1);
        self.dispatches = n;
        self.active = true;
        let reply = router(self, user, action);
        self.active = false;
        record(&mut self.recorder, user, n, hash, action);
        reply
    }

    /// Charge four extra units per unit of weight and stamp the block clock.
    /// On overflow the compiled code selects the saturated sum a second time.
    #[inline]
    fn charge(&mut self, user: &User, action: &Action) {
        let extra = weight(action).saturating_mul(4);
        let row = self.usage.entry(UsageKey(user.0)).or_default();
        let (sum, overflow) = row.weight.overflowing_add(extra);
        row.weight = if overflow {
            row.weight.saturating_add(extra)
        } else {
            sum
        };
        row.charged = self.clock;
    }

    #[inline]
    fn finish(&mut self, result: Reply, flag: u8) -> Converted {
        let reply = convert(result, flag);
        match &mut self.sequence {
            Some(n) => *n = n.saturating_add(1),
            None => self.sequence = Some(1),
        }
        reply
    }

    #[inline]
    fn receipt(&mut self, row: Row) -> Receipt {
        let action = row.action;
        let meta = row.meta;
        let flag = row.flag;
        let user = row.user;
        let result = if row.deadline.map_or(false, |t| t < self.clock.millis()) {
            self.charge(&user, &action);
            Err(ActionError::Expired)
        } else {
            self.dispatch(&{ user }, &action, &row.context)
        };
        let handled = Handled {
            reply: self.finish(result, flag),
            action,
            user,
        };
        Receipt {
            handled,
            meta,
            context: row.context,
        }
    }

    /// The target is the IntoIter::fold instance. The outer owner keeps
    /// the initialized prefix visible when a conversion or callback unwinds.
    #[inline(never)]
    pub fn append(&mut self, rows: Vec<Row>, out: &mut Vec<Receipt>) {
        out.reserve(rows.len());
        let mut batch = Batch {
            committed: out.len(),
            out,
        };
        let mut guard = End {
            n: batch.committed,
            out: &mut batch.committed,
            ptr: batch.out.as_mut_ptr(),
        };
        rows.into_iter().fold((), move |(), row| {
            // SAFETY: one push per consumed row, room for all rows was reserved
            // above. No other code accesses the vector during the fold.
            unsafe {
                guard.push(self.receipt(row));
            }
        });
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
        _d: [0; 0x7c0 - 0x79],
        recorder: [0; 0xb70],
        _d2: [0; 0x968 - 0x7c0],
        usage: IndexMap::default(),
    }));
    other_usage(&mut ex.usage, UsageKey([1; 20]));
    black_box(&ex.usage);
    let mut out = black_box(Vec::new());
    ex.append(black_box(Vec::new()), &mut out);
    black_box(&out);
    drop(black_box(Err::<Success, _>(ActionError::Expired)));
    // Keep both the result and its successful payload as separately dropped values.
    drop(black_box(Success::A14));
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<End>() == 0x18);
    assert!(offset_of!(Exchange, dispatches) == 0x50);
    assert!(offset_of!(Exchange, clock) == 0x60);
    assert!(offset_of!(Exchange, active) == 0x78);
    assert!(offset_of!(Usage, weight) == 8);
    assert!(offset_of!(Usage, charged) == 0x30);
    assert!(offset_of!(Exchange, recorder) == 0x7c0);
    assert!(offset_of!(Exchange, usage) == 0x14d8);
    assert!(size_of::<Row>() == 0x148);
    assert!(offset_of!(Row, deadline) == 0);
    assert!(offset_of!(Row, action) == 0x10);
    assert!(offset_of!(Row, meta) == 0x100);
    assert!(offset_of!(Row, user) == 0x110);
    assert!(offset_of!(Row, flag) == 0x124);
    assert!(offset_of!(Row, context) == 0x125);
    assert!(size_of::<Context>() == 33 && offset_of!(Context, payload) == 1);
    assert!(size_of::<Action>() == 0xf0);
    assert!(size_of::<ActionError>() == 0x70);
    assert!(size_of::<Option<ActionError>>() == 0x70);
    assert!(size_of::<Success>() == 0x80);
    assert!(size_of::<Converted>() == 0x28);
    assert!(offset_of!(Handled, reply) == 0xf0);
    assert!(offset_of!(Handled, user) == 0x118);
    assert!(size_of::<Handled>() == 0x130);
    assert!(size_of::<Receipt>() == 0x168);
    assert!(offset_of!(Receipt, meta) == 0x130);
    assert!(offset_of!(Receipt, context) == 0x140);
    assert!(size_of::<Usage>() == 64 && size_of::<Reply>() == 128);
};

/// Models the length writeback in the caller's closure. The three words
/// precede the exchange reference at closure offset 0x18.
#[repr(C)]
struct End<'a> {
    out: &'a mut usize,
    n: usize,
    ptr: *mut Receipt,
}
impl End<'_> {
    /// Requires a writable uninitialized slot at ptr + n, within the allocation.
    #[inline(always)]
    unsafe fn push(&mut self, receipt: Receipt) {
        unsafe {
            self.ptr.add(self.n).write(receipt);
        }
        self.n = self.n.wrapping_add(1);
    }
}
impl Drop for End<'_> {
    fn drop(&mut self) {
        *self.out = self.n;
    }
}

/// Owned only by the comparison harness. The captured caller allocates a
/// fresh vector. Starting from a nonempty vector also tests the fold's ABI.
struct Batch<'a> {
    out: &'a mut Vec<Receipt>,
    committed: usize,
}
impl Drop for Batch<'_> {
    fn drop(&mut self) {
        // SAFETY: committed starts at the original length and is updated
        // by End only after the corresponding receipts have been written.
        unsafe {
            self.out.set_len(self.committed);
        }
    }
}
