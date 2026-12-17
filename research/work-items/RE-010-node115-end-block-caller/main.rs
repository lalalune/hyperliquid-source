//! Block-end caller at 0x2c71250. Stand-ins below fix only call boundaries.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::panic::Location;
use std::sync::LazyLock;
use tikv_jemallocator::Jemalloc;
use types::*;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[repr(C)]
pub struct Exchange {
    pub sequence: Option<u64>,
    pub _a: [u8; 0x50 - 0x10],
    pub dispatches: u64,
    pub _b: [u8; 0x78 - 0x58],
    pub active: bool,
    pub _c: [u8; 7],
    pub special: Option<u64>,
    pub _d: [u8; 0x670 - 0x90],
    pub p670: [u8; 0x7c0 - 0x670],
    pub p7c0: [u8; 0x968 - 0x7c0],
    pub p968: [u8; 0xa18 - 0x968],
    pub pa18: [u8; 0xb9a - 0xa18],
    pub mode: u8,
    pub rules: [u8; 0xd88 - 0xb9b],
    pub pd88: [u8; 0x1108 - 0xd88],
    pub evm: Evm,
    pub dust: [u64; 7],
    pub high: U256,
    pub _e: [u8; 2],
    pub latched: bool,
    pub wrapped: bool,
    pub _f: [u8; 0x3ac0 - 0x37dc],
    pub p3ac0: [u8; 0x18],
    pub p3ad8: [u8; 0x3ff8 - 0x3ad8],
    pub tallies: BTreeMap<User, Tally>,
    pub _g: [u8; 8],
    pub p4018: [u8; 0x4250 - 0x4018],
    pub p4250: [u8; 16],
}
/// Borrowed exchange fields for the collector, in observed order.
pub struct View<'a> {
    pub mode: u8,
    pub sequence: &'a Option<u64>,
    pub p3ac0: &'a [u8; 0x18],
    pub p7c0: &'a [u8; 0x968 - 0x7c0],
    pub special: &'a Option<u64>,
    pub p3ad8: &'a [u8; 0x3ff8 - 0x3ad8],
    pub pa18: &'a [u8; 0xb9a - 0xa18],
    pub pd88: &'a [u8; 0x1108 - 0xd88],
    pub p968: &'a [u8; 0xa18 - 0x968],
    pub p4018: &'a [u8; 0x4250 - 0x4018],
    pub p4250: &'a [u8; 16],
    pub p670: &'a [u8; 0x7c0 - 0x670],
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Exchange, special) == 0x80);
    assert!(offset_of!(Exchange, mode) == 0xb9a);
    assert!(offset_of!(Exchange, rules) == 0xb9b);
    assert!(offset_of!(Exchange, evm) == 0x1108);
    assert!(offset_of!(Exchange, dust) == 0x3780);
    assert!(offset_of!(Exchange, high) == 0x37b8);
    assert!(offset_of!(Exchange, latched) == 0x37da);
    assert!(offset_of!(Exchange, wrapped) == 0x37db);
    assert!(offset_of!(Exchange, tallies) == 0x3ff8);
    assert!(offset_of!(Exchange, p4018) == 0x4018);
    assert!(offset_of!(Exchange, p4250) == 0x4250);
};

unsafe extern "Rust" {
    safe fn success_reply(success: &Success, flag: bool) -> Converted;
    safe fn error_text(error: &ActionError, flag: bool) -> String;
    safe fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply;
    safe fn report(kind: u32, at: &'static Location<'static>);
    safe fn collect_ext(evm: &mut Evm, arg: &u64, view: &View, rules: &[u8; 0xd88 - 0xb9b]) -> Collected;
    safe fn settle_ext(ex: u64, total: u64) -> Settled;
    safe fn drain_ext(sends: Vec<Send>, dust: [u64; 7]) -> Vec<Send>;
    safe fn wrapped_ext(user: User, action: Action, context: [u8; 32]) -> Handled;
    safe fn switch() -> [u64; 3];
}
/// A 24-byte value. Its type is unknown: only its initialization is observed here.
static SWITCH: LazyLock<[u64; 3]> = LazyLock::new(|| switch());

#[inline(never)]
fn collect(evm: &mut Evm, arg: &u64, view: &View, rules: &[u8; 0xd88 - 0xb9b]) -> Collected {
    collect_ext(evm, arg, view, rules)
}
#[inline(never)]
fn settle(ex: &mut Exchange, total: u64) -> Settled {
    ex.dispatches = 7;
    settle_ext(ex.dispatches, total)
}
#[inline(never)]
fn drain(sends: &mut Vec<Send>, dust: &mut [u64; 7]) {
    let taken = std::mem::take(sends);
    *sends = drain_ext(taken, *dust);
}
#[inline(never)]
fn wrapped(ex: &mut Exchange, user: &User, action: Action, context: [u8; 32]) -> Handled {
    ex.dispatches = 7;
    wrapped_ext(*user, action, context)
}
#[inline(never)]
fn describe(error: &ActionError, flag: bool) -> String {
    error_text(error, flag)
}
#[inline(never)]
fn router(ex: &mut Exchange, user: &User, action: &Action) -> Reply {
    central(ex, user, action)
}

#[inline]
#[track_caller]
fn note(kind: u32) {
    report(kind, Location::caller())
}

#[inline]
fn add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            note(0);
            a.saturating_add(b)
        }
    }
}
#[inline]
fn grow(slot: &mut u64, extra: u64) {
    let (sum, over) = slot.overflowing_add(extra);
    *slot = if over { slot.saturating_add(extra) } else { sum };
}
mod tally {
    use super::*;
    use std::collections::btree_map::Entry;
    #[inline(never)]
    pub fn entry(map: &mut BTreeMap<User, Tally>, user: User) -> Entry<'_, User, Tally> {
        map.entry(user)
    }
}
use tally::entry;

mod nest {
    use super::*;
    pub fn nested(ex: &mut Exchange, user: User, action: Action, context: [u8; 32]) -> Handled {
        wrapped(ex, &user, action, context)
    }
}
use nest::nested;

// Separate modules without `#[inline]`: ThinLTO imports these after the local passes.
mod reply {
    use super::*;
    pub fn failed(error: ActionError, flag: bool) -> Converted {
        Converted::Failed(describe(&error, flag))
    }
}
use reply::failed;

impl Exchange {
    #[inline]
    fn sender(&self, token: u64) -> User {
        let bytes = if Some(token) == self.special {
            [0x22; 20]
        } else {
            let tail = token.to_be_bytes();
            let mut bytes = [0; 20];
            bytes[0] = 0x20;
            bytes[12..].copy_from_slice(&tail);
            bytes
        };
        User(bytes)
    }
    #[inline]
    fn dispatch(&mut self, user: &User, action: &Action) -> Reply {
        self.dispatches = self.dispatches.saturating_add(1);
        self.active = true;
        let reply = router(self, user, action);
        self.active = false;
        reply
    }
    #[inline]
    fn execute(&mut self, user: &User, action: &Action) -> Reply {
        let reply = self.dispatch(user, action);
        self.bump();
        reply
    }
    #[inline]
    fn latch(&mut self) {
        if !self.latched {
            self.latched = true;
            note(3);
        }
    }
    #[inline]
    fn bump(&mut self) {
        match &mut self.sequence {
            Some(n) => *n = n.saturating_add(1),
            None => self.sequence = Some(1),
        }
    }
    #[inline(never)]
    pub fn end_block(&mut self, arg: &u64) -> Vec<Handled> {
        let mode = self.mode;
        let view = View {
            sequence: &self.sequence,
            p3ac0: &self.p3ac0,
            p7c0: &self.p7c0,
            special: &self.special,
            p3ad8: &self.p3ad8,
            pa18: &self.pa18,
            pd88: &self.pd88,
            p968: &self.p968,
            p4018: &self.p4018,
            p4250: &self.p4250,
            p670: &self.p670,
            mode,
        };
        let collected = collect(&mut self.evm, arg, &view, &self.rules);
        let Collected { deltas, mut sends, queued } = collected;
        let total = sends.iter().filter(|s| s.token == 0).map(|s| s.amount).fold(0, add);
        let halted = match settle(self, total) {
            Ok(None) => self.latched,
            Err(()) => { self.latch(); true },
            Ok(Some(high)) => match high {
                Some(high) if high.above(self.high) => {
                    LazyLock::force(&SWITCH);
                    self.high = high;
                    self.latched
                }
                Some(_) => self.latched,
                None => { self.latch(); true },
            },
        };
        if halted {
            drain(&mut sends, &mut self.dust);
        }
        for (user, amount) in deltas {
            grow(&mut entry(&mut self.tallies, user).or_default().total, amount);
        }
        let mut out = Vec::with_capacity(sends.len() + queued.len());
        for Send { context, token, amount, user } in sends {
            let sender = self.sender(token);
            let action = Action::SystemSend(Transfer { user, token, amount });
            let handled = if self.wrapped {
                wrapped(self, &sender, action, context)
            } else {
                let result = self.execute(&sender, &action);
                Handled {
                    user: sender,
                    action,
                    reply: match result {
                        Ok(ref success) => success_reply(success, false),
                        Err(error) => failed(error, false),
                    },
                }
            };
            out.push(handled);
        }
        for Queued { user, action, context } in queued {
            out.push(nested(self, user, action, context));
        }
        out
    }
}

#[inline(never)]
fn other_tallies(m: &mut BTreeMap<User, Tally>, key: User) {
    m.entry(key).or_default().total = 5;
    m.entry(User([3; 20])).or_default().rest[0] = 5;
    black_box(m.get(&key));
}
#[inline(never)]
fn other_out(v: &mut Vec<Handled>, w: &mut Vec<Handled>) {
    v.push(w.pop().unwrap());
    v.push(w.pop().unwrap());
}

// Keeps the declared callees and the drop glue instantiated. Never executed.
fn main() {
    black_box(describe(&black_box(ActionError::Text(String::new())), black_box(true)));
    let mut ex: Box<Exchange> = black_box(unsafe { Box::new(std::mem::zeroed()) });
    other_tallies(&mut ex.tallies, User([1; 20]));
    let out = ex.end_block(&black_box(3));
    let mut out = black_box(out);
    other_out(&mut out, &mut black_box(Vec::new()));
    black_box(&out);
    let d = black_box(Table(Map::Tree(BTreeMap::<User, u64>::new())));
    let mut it = black_box(d.into_iter());
    black_box(it.next());
    drop(black_box(it));
    drop(black_box(Table(Map::Compact(VecDeque::<(User, u64)>::new()))));
    drop(black_box(Vec::<Queued>::new()));
    drop(black_box(Vec::<Queued>::new().into_iter()));
    let _ = black_box(LazyLock::force(&SWITCH));
}

