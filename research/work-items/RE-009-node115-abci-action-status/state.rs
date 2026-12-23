//! RE-009 #3923. Static model of the three node #115 ABCI action status callers.
//! The sole comparison roots are Engine::execute::<true/false> in the compact
//! and expanded layouts selected by roots(). The stand-ins below describe the
//! observed calling conventions. No externally called routine earns a match.

#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;
use std::mem::{offset_of, size_of, MaybeUninit};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

// The single-write map hasher is adapted from the MIT RE-010 wrapped-action
// caller. It keeps the two words of IndexMap state at +56 and +64.

#[derive(Clone, Copy, Default)]
pub struct SipState {
    pub k0: u64,
    pub k1: u64,
}

#[derive(Clone, Copy)]
/// Only the single 20-byte write used by UsageKey::hash is in scope here.
pub struct SipH {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
}

#[inline(never)]
fn mixing_pair(a: u64, b: u64, r: u32) -> (u64, u64) {
    let sum = a.wrapping_add(b);
    (sum, b.rotate_left(r) ^ sum)
}
impl SipH {
    #[inline(always)]
    fn round(&mut self) {
        (self.v0, self.v1) = mixing_pair(self.v0, self.v1, 13);
        (self.v2, self.v3) = mixing_pair(self.v2, self.v3, 16);
        (self.v0, self.v3) = mixing_pair(self.v0.rotate_left(32), self.v3, 21);
        (self.v2, self.v1) = mixing_pair(self.v2, self.v1, 17);
        self.v2 = self.v2.rotate_left(32)
    }
    #[inline(always)]
    fn block(&mut self, word: u64) {
        self.v3 ^= word;
        self.round();
        self.v0 ^= word;
    }
}
impl Hasher for SipH {
    #[inline(always)]
    fn write(&mut self, b: &[u8]) {
        assert_eq!(b.len(), 20);
        self.block(u64::from_le_bytes(b[0..8].try_into().unwrap()));
        self.block(u64::from_le_bytes(b[8..16].try_into().unwrap()));
        self.tail = u64::from(u32::from_le_bytes(b[16..20].try_into().unwrap())) | 20u64 << 56;
    }
    #[inline(always)]
    fn finish(&self) -> u64 {
        let mut h = *self;
        h.block(h.tail);
        h.v2 ^= 255;
        h.round();
        h.round();
        h.round();
        h.v0 ^ h.v1 ^ h.v2 ^ h.v3
    }
}

impl BuildHasher for SipState {
    type Hasher = SipH;

    #[inline(always)]
    fn build_hasher(&self) -> SipH {
        SipH {
            tail: 0,
            v0: self.k0 ^ 0x736f6d6570736575,
            v1: self.k1 ^ 0x646f72616e646f6d,
            v2: self.k0 ^ 0x6c7967656e657261,
            v3: self.k1 ^ 0x7465646279746573,
        }
    }
}

/// Key of the usage map at +0x968 or +0x14d8. The entry layout and clock
/// conversion follow the MIT RE-010 stream action caller model.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UsageKey(pub [u8; 20]);
impl std::hash::Hash for UsageKey {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
pub type UsageMap = IndexMap<UsageKey, Usage, SipState>;

/// The 12 clock bytes at exchange +0x60: packed date, seconds, nanoseconds.
#[derive(Clone, Copy)]
pub struct Clock {
    date: i32,
    seconds: u32,
    nanos: u32,
}
impl Default for Clock {
    // The vacant entry at 0x26f6c09 stores this date and two zero words.
    fn default() -> Self {
        Clock {
            date: 0xf6401a,
            seconds: 0,
            nanos: 0,
        }
    }
}
impl Clock {
    /// Days from the common era of a date packed as year, ordinal and flags.
    fn days(&self) -> i32 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            days -= excess * 146_097;
        }
        let century = year / 100;
        days += ((year * 1461) >> 2) - century + (century >> 2);
        days + ((self.date as u32 >> 4) & 0x1ff) as i32
    }
    #[inline]
    fn subsec_millis(&self) -> u32 {
        self.nanos / 1_000_000
    }
    #[inline]
    fn timestamp(&self) -> i64 {
        (self.days() as i64 - 719_163) * 86_400 + self.seconds as i64
    }
    /// Binding the product first gives the addition its native operand order.
    #[inline]
    fn timestamp_millis(&self) -> i64 {
        let as_ms = self.timestamp() * 1000;
        as_ms + self.subsec_millis() as i64
    }
    fn millis(self) -> u64 {
        self.timestamp_millis().max(0) as u64
    }
}

/// A 64-byte map value. Only weight and charged are used by the caller.
#[repr(C)]
pub struct Usage {
    first: u64,
    weight: u64,
    middle: [u64; 4],
    charged: Clock,
    flags: [u8; 3],
}
impl Default for Usage {
    fn default() -> Self {
        Usage {
            first: 0,
            weight: 0,
            middle: [0; 4],
            charged: Clock::default(),
            flags: [0, 2, 0],
        }
    }
}

pub struct Owned(u64);
impl Drop for Owned {
    fn drop(&mut self) {
        release(self)
    }
}

/// Unknown and Expired model immediate errors. All remaining variants are
/// storage and drop witnesses. They allow a 112-byte error with tag 418
/// available as the success niche. They are not an error catalogue.
#[repr(u16)]
pub enum ActionError {
    Payload(Owned) = 0,
    Pair(Owned, Owned) = 1,
    Text(String) = 2,
    List(Vec<Owned>) = 3,
    Triple(Owned, Owned, String) = 4,
    Bytes([u8; 6]) = 5,
    Unknown = 0x36,
    Expired = 0xd0,
    Opaque([MaybeUninit<u128>; 6]) = 417,
}
/// Fifteen success tags, so a failed reply takes tag 15.
#[repr(u8)]
pub enum Success {
    A0([MaybeUninit<u128>; 7]) = 0,
    A1(Owned) = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    A14 = 14,
}
pub type Reply = Result<Success, ActionError>;

/// Split the input into the three observed 20-byte spans after its flag.
/// The middle span is copied on the error path but never consulted on success.
#[repr(C)]
pub struct Signed {
    flag: u8,
    inline: UsageKey,
    other: UsageKey,
    owner: UsageKey,
}
pub type Check = Result<Signed, ActionError>;
pub type Prior = Result<(), ActionError>;

/// Opaque action. Interior mutability keeps the envelope reloads across
/// external calls. The representation does not identify the actual payload.
#[repr(C)]
pub struct Action(std::cell::UnsafeCell<[u64; 30]>);
#[repr(C)]
pub struct Envelope {
    deadline: Option<u64>,
    action: Action,
    opaque: [u64; 9],
    nonce: u64,
    who: Option<UsageKey>,
    flag: bool,
}

impl std::fmt::Debug for ActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        debug_error(self, f)
    }
}

/// Slot +0x20 follows the header and one method of unknown signature.
pub trait Observer {
    fn other(&self);
    fn record_status(&self, inline: UsageKey, failed: bool, bytes: usize);
}

/// The second fast specialization shifts fields after the clock by 0xb70.
/// Gaps delimit the known fields and do not assert the size of each child.
#[repr(C)]
pub struct Exchange<const PAD: usize> {
    head: [u64; 0x60 / 8],
    clock: Clock,
    pad: [u8; PAD],
    usage: UsageMap,
    gap0: [u8; 0xb40 - 0x968 - 72],
    attempts: u64,
    successes: u64,
    gap1: [u8; 0xd88 - 0xb50],
    fallback: [u64; (0x1078 - 0xd88) / 8],
    allowed: BTreeSet<[u8; 20]>,
    gap2: [u8; 0x3af0 - 0x1078 - 24],
    tracker: [u64; (0x4278 - 0x3af0) / 8],
    observer: Option<Box<dyn Observer>>,
}
#[repr(C)]
pub struct Engine<'a, const PAD: usize>(pub &'a mut Exchange<PAD>);

#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::{candidate, check_nonce, debug_error, lookup, message, release, weight, wrapped};

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn candidate(state: &[u64; (0x1078 - 0xd88) / 8]) -> Option<&Row>;
    safe fn debug_error(value: &ActionError, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result;
    safe fn release(value: &mut Owned);
    safe fn lookup(state: &mut [u64; (0x4278 - 0x3af0) / 8], owner: &UsageKey) -> *mut u8;
    safe fn check_nonce(
        row: *mut u8,
        clock: Clock,
        user: &UsageKey,
        nonce: u64,
        pending: Option<&u64>,
    ) -> Prior;
    safe fn weight(action: &Action) -> u64;
    safe fn message(envelope: &Envelope) -> Result<Vec<u8>, ActionError>;
    safe fn wrapped(
        state: *mut u8,
        user: &UsageKey,
        action: &Action,
        flag: bool,
        deadline: Option<u64>,
        context: Option<UsageKey>,
    ) -> Reply;
}

impl<const PAD: usize> Exchange<PAD> {
    #[inline(always)]
    fn admit(&mut self, user: &UsageKey, owner: UsageKey, nonce: u64) -> Prior {
        self.attempts = self.attempts.saturating_add(1);
        let row = lookup(&mut self.tracker, &owner);
        preflight(row, self.clock, user, nonce, None)?;
        self.successes = self.successes.saturating_add(1);
        Ok(())
    }
    /// Call boundary at 0x2c766e0. Keep owned arguments live across the
    /// opaque check. Only its caller is part of this comparison.
    #[inline(never)]
    fn prior(&mut self, user: UsageKey, owner: UsageKey, nonce: u64) -> Prior {
        self.attempts = self.attempts.saturating_add(1);
        let row = lookup(&mut self.tracker, &owner);
        check_nonce(row, self.clock, &user, nonce, None)?;
        self.successes = self.successes.saturating_add(1);
        Ok(())
    }
    /// Both branches update the same row and store a twelve-byte timestamp.
    /// The two selections on carry survive in each native path.
    #[inline(always)]
    fn charge(&mut self, key: UsageKey, amount: u64) {
        let row = self.usage.entry(key).or_default();
        let (sum, overflow) = row.weight.overflowing_add(amount);
        row.weight = if overflow {
            row.weight.saturating_add(amount)
        } else {
            sum
        };
        row.charged = self.clock;
    }
    // The two wrapped call boundaries differ in whether the key is owned.
    #[inline(never)]
    fn dispatch(
        &mut self,
        user: &UsageKey,
        action: &Action,
        flag: bool,
        deadline: Option<u64>,
        context: Option<UsageKey>,
    ) -> Reply {
        let key = *user;
        wrapped(
            self as *mut _ as *mut u8,
            &key,
            action,
            flag,
            deadline,
            context,
        )
    }
    #[inline(never)]
    fn keyed(
        &mut self,
        user: UsageKey,
        action: &Action,
        flag: bool,
        deadline: Option<u64>,
        context: Option<UsageKey>,
    ) -> Reply {
        wrapped(
            self as *mut _ as *mut u8,
            &user,
            action,
            flag,
            deadline,
            context,
        )
    }
}

const COMPACT: usize = 0x968 - 0x6c;
const EXPANDED: usize = COMPACT + 0xb70;

// The clock is fixed for both specializations.
const _: () = {
    assert!(size_of::<Engine<COMPACT>>() == 8);
    assert!(offset_of!(Exchange<COMPACT>, usage) == 0x968);
    assert!(offset_of!(Exchange<EXPANDED>, usage) == 0x14d8);
    assert!(offset_of!(Exchange<COMPACT>, clock) == 0x60);
    assert!(offset_of!(Exchange<COMPACT>, attempts) == 0xb40);
    assert!(offset_of!(Exchange<COMPACT>, successes) == 0xb48);
    assert!(offset_of!(Exchange<COMPACT>, fallback) == 0xd88);
    assert!(offset_of!(Exchange<COMPACT>, allowed) == 0x1078);
    assert!(offset_of!(Exchange<COMPACT>, tracker) == 0x3af0);
    assert!(offset_of!(Exchange<COMPACT>, observer) == 0x4278);
    assert!(offset_of!(Exchange<EXPANDED>, clock) == 0x60);
    assert!(offset_of!(Exchange<EXPANDED>, attempts) == 0x16b0);
    assert!(offset_of!(Exchange<EXPANDED>, successes) == 0x16b8);
    assert!(offset_of!(Exchange<EXPANDED>, fallback) == 0x18f8);
    assert!(offset_of!(Exchange<EXPANDED>, allowed) == 0x1be8);
    assert!(offset_of!(Exchange<EXPANDED>, tracker) == 0x4660);
    assert!(offset_of!(Exchange<EXPANDED>, observer) == 0x4de8);
};

impl<const PAD: usize> Engine<'_, PAD> {
    #[inline(never)]
    pub fn execute<const FAST: bool>(
        &mut self,
        envelope: &Envelope,
        checked: Check,
        descriptor: UsageKey,
    ) -> Reply {
        let Signed { inline, owner, .. } = checked?;
        // The lookup closure takes a stack copy. The two fast calls use
        // a distinct borrow, which LLVM forwards to the input pointer.
        let admitted = inline;
        let x = &mut *self.0;
        if !x.usage.contains_key(&inline)
            && !x.allowed.contains(&descriptor.0)
            && fallback(&x.fallback, &inline.0).is_none()
        {
            return Err(ActionError::Unknown);
        }
        // A direct failure of the slow call leaves here. Keeping the fast
        // result local also reproduces its separate expired-tag store.
        let prior = if FAST {
            x.admit(&admitted, owner, envelope.nonce)
        } else {
            x.prior(inline, owner, envelope.nonce)?;
            Ok(())
        };
        prior?;
        if let Some(d) = envelope.deadline {
            if d < x.clock.millis() {
                let amount = weight(&envelope.action).saturating_mul(5);
                x.charge(inline, amount);
                return Err(ActionError::Expired);
            }
        }
        let amount = weight(&envelope.action);
        x.charge(inline, amount);
        let reply = if FAST {
            x.dispatch(
                &admitted,
                &envelope.action,
                envelope.flag,
                envelope.deadline,
                Some(descriptor),
            )
        } else {
            x.keyed(
                inline,
                &envelope.action,
                envelope.flag,
                envelope.deadline,
                Some(descriptor),
            )
        };
        if let Some(observer) = &x.observer {
            // The envelope is encoded only if an observer exists. Pass its
            // length, preserving the temporary buffer through the callback.
            observer.record_status(inline, reply.is_err(), message(envelope).unwrap().len());
        }
        reply
    }
}

/// Additional monomorphization roots from the RE-010 stream caller model.
/// Multiple uses keep lookup and or_default out of line.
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

/// Retain all three subject functions and their destructors in the object.
#[no_mangle]
pub fn roots() {
    black_box(Engine::<COMPACT>::execute::<true> as *const ());
    black_box(Engine::<EXPANDED>::execute::<true> as *const ());
    black_box(Engine::<COMPACT>::execute::<false> as *const ());
    black_box(other_usage as *const ());
    black_box(std::ptr::drop_in_place::<Reply> as *const ());
    black_box(std::ptr::drop_in_place::<ActionError> as *const ());
}
const _: () = {
    assert!(size_of::<UsageMap>() == 72 && size_of::<Usage>() == 64);
    assert!(offset_of!(Usage, weight) == 8 && offset_of!(Usage, charged) == 0x30);
    assert!(size_of::<Clock>() == 12 && size_of::<UsageKey>() == 20);
    assert!(offset_of!(Signed, inline) == 1 && offset_of!(Signed, owner) == 41);
    assert!(size_of::<Envelope>() == 0x168);
    assert!(offset_of!(Envelope, action) == 0x10);
    assert!(offset_of!(Envelope, nonce) == 0x148);
    assert!(offset_of!(Envelope, flag) == 0x165);
    assert!(size_of::<Check>() == 112 && size_of::<Prior>() == 112 && size_of::<Reply>() == 128);
};

// Interposable boundaries model the GOT calls while exposing the lifetime
// of the input key to LLVM. The external candidate selector stands for the
// unmodeled search at 0x3c3d240. The caller inspects only Option::is_none.
#[repr(C)]
pub struct Row {
    pub key: [u8; 20],
    pub owner: [u8; 20],
}

#[inline(never)]
#[no_mangle]
pub fn fallback(state: &[u64; (0x1078 - 0xd88) / 8], key: &[u8; 20]) -> Option<[u8; 20]> {
    let row = candidate(state)?;
    (row.key == *key).then_some(row.owner)
}

#[no_mangle]
#[inline(never)]
pub fn preflight(
    row: *mut u8,
    clock: Clock,
    user: &UsageKey,
    nonce: u64,
    pending: Option<&u64>,
) -> Prior {
    let key = *user;
    check_nonce(row, clock, &key, nonce, pending)
}
