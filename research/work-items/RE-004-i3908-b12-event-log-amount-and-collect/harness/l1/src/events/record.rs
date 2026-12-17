#![forbid(unsafe_code)]
//! Record constructors.

use super::{Context, Event, Record, User};
use crate::parse::Meta;

/// Stand-in for `0x421dc00`: pure mixing with the same argument shape (body not claimed).
#[inline(never)]
pub(crate) fn event_hash(kind: u8, a: u64, b: u64, c: u64) -> [u8; 32] {
    let mut hash = [kind; 32];
    let mut word = a;
    for (i, byte) in hash.iter_mut().enumerate() {
        word = word.rotate_left(7).wrapping_mul(b | 1) ^ c ^ i as u64;
        *byte ^= word as u8;
    }
    hash
}

#[inline(always)]
fn record(context: &Context, what: u8, event: impl FnOnce() -> Event) -> Record {
    Record { time: context.time, hash: context.hash(what), event: event() }
}

#[inline(always)]
fn record_with(context: &Context, hash: [u8; 32], event: impl FnOnce() -> Event) -> Record {
    Record { time: super::clock::time(context), hash, event: event() }
}

impl Context {
    fn hash(&self, kind: u8) -> [u8; 32] {
        if self.tag == 1 { event_hash(kind, self.b, self.a, 0) } else { [0; 32] }
    }
}

pub fn first(context: &Context, meta: &Meta, what: u8, amount: u64, token: usize, user: User) -> Record {
    record(context, what, move || Event::First { amount: meta.units(token, amount), user })
}

#[allow(clippy::too_many_arguments)]
pub fn second(context: &Context, what: u8, amount: u64, token: usize, to: User, from: User, flag: bool, meta: &Meta) -> Record {
    record(context, what, move || Event::Second { amount: meta.units(token, amount), from, to, flag })
}

#[allow(clippy::too_many_arguments)]
pub fn third(context: &Context, amount: u64, token: usize, user: User, what: u8, flag: bool, meta: &Meta) -> Record {
    let hash = if flag { [0; 32] } else { context.hash(what) };
    record_with(context, hash, move || Event::Third { amount: meta.units(token, amount), user, flag })
}
