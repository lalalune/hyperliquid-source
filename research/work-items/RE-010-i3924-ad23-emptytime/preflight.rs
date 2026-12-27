//! RE-010 #3924. Independent preflight for Linux #115 at 0x3becda0.
//! Field names and the grouping of bits into Rust types are hypotheses.
//! The only actions accepted by this probe are inert test values.
#![allow(dead_code)]
use chrono::NaiveDateTime as Clock;
use std::hint::{black_box, select_unpredictable};
use std::mem::{MaybeUninit, offset_of, size_of};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1_map;
use l1_map::{Entry, L1Map};

type User = [u8; 20];
use details::{Action, Event, Row, Settings};
#[repr(C)]
pub struct Exchange {
    sequence: Option<u64>,
    one: [u8; 24],
    first: u64,
    two: [u8; 48],
    now: Clock,
}
#[repr(C)]
pub struct Request<'a> {
    deadline: Option<u64>,
    settings: Settings,
    action: &'a Action,
    exchange: &'a Exchange,
    user: User,
    effective: User,
    flag: bool,
    context: Option<[u8; 32]>,
}

// Anonymous variants bound the observed sizes and tag ranges. The synthetic
// fault records disposal through a callback. No native payload is read.
#[repr(u16)]
pub enum Error {
    Other([MaybeUninit<u128>; 6]) = 0,
    Fault(fn(&Error), fn(Event)),
    Expired = 0xd0,
    Last = 417,
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        if let Self::Fault(report, _) = self {
            report(self)
        }
    }
}
#[repr(u8)]
pub enum Success {
    A0([MaybeUninit<u128>; 7]) = 0,
    A1,
    A2,
    A3,
    A4,
    A5,
    A6,
    A7,
    A8,
    A9,
    A10,
    A11,
    A12,
    Queued([u64; 2], Clock),
    Unit,
}
type Early = Result<Option<Success>, Error>;
#[inline(never)]
fn duplicate(action: &Action) -> Action {
    action.clone()
}
// The private probe binary supplies the unique definition of the companion
// crate's Rust-ABI release boundary. Signatures and Rust types are identical.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn release_preflight_action(action: &mut Action) {
    (action.observe)(Event::Release)
}
type Queue = L1Map<Clock, Vec<Row>>;
#[repr(C)]
pub struct Checks {
    pending: Queue,
    counts: L1Map<User, u64>,
    history: L1Map<User, Clock>,
    total: u64,
    other: u64,
    scale: f64,
}
const _: () = {
    assert!(
        size_of::<Settings>() == 64
            && offset_of!(Settings, default) == 40
            && offset_of!(Settings, floor) == 56
    );
    assert!(
        size_of::<Action>() == 240 && size_of::<Clock>() == 12 && size_of::<Option<Clock>>() == 12
    );
    assert!(size_of::<Result<f64, Error>>() == 112 && size_of::<Queue>() == 32);
    assert!(offset_of!(Checks, counts) == 0x20 && offset_of!(Checks, history) == 0x40);
    assert!(offset_of!(Checks, total) == 0x60 && offset_of!(Checks, scale) == 0x70);
    assert!(offset_of!(Exchange, now) == 0x60 && offset_of!(Exchange, first) == 0x28);
    assert!(offset_of!(Request, settings) == 0x10 && offset_of!(Request, action) == 0x50);
    assert!(offset_of!(Request, exchange) == 0x58 && offset_of!(Request, user) == 0x60);
    assert!(offset_of!(Request, effective) == 0x74 && offset_of!(Request, flag) == 0x88);
    assert!(offset_of!(Request, context) == 0x89 && offset_of!(Request, deadline) == 0);
    assert!(size_of::<Request>() == 0xb0 && size_of::<Row>() == 328);
    assert!(offset_of!(Row, deadline) == 0 && offset_of!(Row, action) == 0x10);
    assert!(offset_of!(Row, meta) == 0x100 && offset_of!(Row, user) == 0x110);
    assert!(offset_of!(Row, flag) == 0x124 && offset_of!(Row, context) == 0x125);
    assert!(size_of::<Error>() == 112 && size_of::<Early>() == 128);
};

#[inline(never)]
fn touch(history: &mut L1Map<User, Clock>, key: &User, now: Clock) -> Option<Clock> {
    history.insert(*key, now)
}
// Boundary at 0x36c3030. This fixture asks the synthetic action for its
// selected value. Only the caller's use of the result is compared here.
#[inline(never)]
fn delay(action: &Action, mut settings: Settings) -> Result<f64, Error> {
    fn discard(err: &Error) {
        if let Error::Fault(_, observe) = err {
            observe(Event::Discard)
        }
    }
    (action.select)(action, &mut settings).ok_or_else(|| Error::Fault(discard, action.observe))
}
#[inline(never)]
fn user_slot<'a>(counts: &'a mut L1Map<User, u64>, key: &User) -> Entry<'a, User, u64> {
    counts.entry(*key)
}
// Distinguish both zeros, positive subnormals and finite positive normals.
// The after-subtraction comparisons are unsigned. For subnormals the
// comparison uses the signed encoding intact, for normals it uses magnitude.
fn nonnegative(x: f64) -> f64 {
    let bits = x.to_bits();
    let magnitude = bits & i64::MAX as u64;
    let positive = x.is_sign_positive();
    let normal = magnitude.wrapping_sub(f64::MIN_POSITIVE.to_bits())
        < (f64::INFINITY.to_bits() - f64::MIN_POSITIVE.to_bits());
    let positive_subnormal = bits.wrapping_sub(1) < f64::MIN_POSITIVE.to_bits() - 1;
    let zero = magnitude == 0;
    let signed = select_unpredictable(!positive, 0., x);
    let regular = select_unpredictable(normal, signed, 0.);
    let finite = if positive_subnormal { x } else { regular };
    select_unpredictable(zero, x, finite)
}

// The request is exclusively borrowed in this witness. Its data is read
// only. The helper receives a copy of the settings.
#[inline(never)]
pub fn preflight(checks: &mut Checks, req: &mut Request) -> Early {
    let Request {
        user,
        action,
        exchange,
        flag,
        deadline,
        context,
        ..
    } = *req;
    let stop = 'select: {
        if context.is_some() {
            break 'select None;
        }
        let key = &req.effective;
        touch(&mut checks.history, key, exchange.now);

        // Keep the fallible step separate. The caller transfers the entire
        // error to the destructor and the fallback bypasses the floor.
        let selected = {
            #[inline(always)]
            fn choose(action: &Action, req: &Request) -> Result<f64, Error> {
                let value = delay(action, req.settings)?;
                Ok(value)
            }
            choose(action, &req)
        };
        let seconds = selected
            .map(|value| {
                if req.settings.floor != 1 || value > req.settings.default {
                    value
                } else {
                    req.settings.default
                }
            })
            .unwrap_or(0.4);
        let seconds = nonnegative(seconds * checks.scale);
        if !(seconds > 0.) {
            return Ok(None);
        }

        // A vacant counter is observable even on expiry. The key here is
        // the original one, distinct from the history key above.
        let count = user_slot(&mut checks.counts, &req.user).or_default();
        let due = support::add_seconds(&exchange.now, seconds);
        if let Some(limit) = deadline {
            if limit < due.and_utc().timestamp_millis().max(0) as u64 {
                break 'select Some(Error::Expired);
            }
        }
        let meta = [exchange.first, exchange.sequence.unwrap_or_default()];
        checks.pending.entry(due).or_default().push(Row {
            deadline,
            action: duplicate(action),
            meta,
            user,
            flag,
            context,
        });
        *count = count.saturating_add(1);
        checks.total = checks.total.saturating_add(1);
        return Ok(Some(Success::Queued(meta, due)));
    };
    match stop {
        None => Ok(None),
        Some(e) => Err(e),
    }
}

// Retain the Rust ABI of the independently measured boundaries in the
// optimized executable. The verifier only executes the test binary.
fn main() {
    black_box([
        preflight as *const (),
        delay as *const (),
        user_slot as *const (),
        touch as *const (),
    ]);
}
#[cfg(test)]
mod cases;
