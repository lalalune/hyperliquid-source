//! Create-sub-account handler of the timed and recording action routers.
#![allow(dead_code, improper_ctypes)]
use std::hint::black_box;
use std::iter::once;
use std::num::NonZeroU32;
use chrono::{DateTime, NaiveDateTime, Utc};
use indexmap::IndexMap;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A 20-byte address. Hashing feeds the raw bytes, without a length prefix.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User([u8; 20]);
impl std::hash::Hash for User {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
pub type Hash = [u64; 4];

/// 112 bytes. 0xe7: the new address is already a sub-account.
#[repr(u16)]
pub enum Error { Other([u128; 6]), Exists(User) = 0xe7, Last = 0x1a1 }
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Created(User) = 7, Done = 0xe }

/// One row of an owner's sub-account list (64 bytes).
pub struct Row { name: String, child: User, owner: User }
#[repr(C)]
pub struct Context { tag: u32, p: u32, b: u64, q: [u64; 3], a: u64 }

#[derive(Clone, Copy, PartialEq)]
pub struct Extra { e0: f64, e1: f64, e2: f64, e3: f64, e4: f64, e5: f64, e6: f64, date: NonZeroU32, e7: f64 }
#[derive(Clone, Copy, PartialEq)]
pub struct Base { b0: f64, b1: f64, b2: f64, b3: f64, b4: f64, extra: Option<Extra> }
/// Fee settings of one user (0x78 bytes).
#[derive(Clone, Copy, PartialEq)]
pub struct FeeState { factor: f64, base: Base }

#[derive(Default)]
pub struct Slot64([u64; 8]);
#[derive(Default)]
pub struct Slot80([u64; 10]);

#[repr(C)]
pub struct Fees { p: [u8; 0xb0], overrides: IndexMap<User, Option<FeeState>> }
#[repr(C)]
pub struct Tracker { rows: IndexMap<User, Vec<Row>> }

/// Event recorder parts of the recording state.
pub enum Event { V0, V1, V2, V3, V4, V5, Big(Vec<u8>, [u64; 22]), SubAccount { name: String, user: User, sub: User } }
pub struct Record { time: NaiveDateTime, hash: Hash, event: Event }
pub struct Sink { name: String, words: [u64; 72] }
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Header { height: u64, time: Option<NaiveDateTime> }

#[cfg(timed)]
#[repr(C)]
pub struct State {
    ctx: Context,
    p0: [u8; 0x60 - 0x30],
    clock: NaiveDateTime,
    p1: [u8; 0x3f0 - 0x6c],
    slots: IndexMap<User, Slot80>,
    p2: [u8; 0x7d8 - 0x438],
    fees: Fees,
    p3: [u8; 0x968 - 0x8d0],
    subs: IndexMap<User, Slot64>,
    p4: [u8; 0xb9a - 0x9b0],
    mode: u8,
    p5: [u8; 0x3c58 - 0xb9b],
    tracker: Tracker,
}
#[cfg(recording)]
#[repr(C)]
pub struct State {
    ctx: Context,
    p0: [u8; 0x60 - 0x30],
    clock: NaiveDateTime,
    p1: [u8; 0x3f0 - 0x6c],
    slots: IndexMap<User, Slot80>,
    p2: [u8; 0xf58 - 0x438],
    sink: Option<Sink>,
    p3: [u8; 0x1310 - 0x11b0],
    header: Header,
    delay: bool,
    p4: [u8; 0x1348 - 0x1329],
    fees: Fees,
    p5: [u8; 0x14d8 - 0x1440],
    subs: IndexMap<User, Slot64>,
    p6: [u8; 0x170a - 0x1520],
    mode: u8,
    p7: [u8; 0x47c8 - 0x170b],
    tracker: Tracker,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<FeeState>() == 0x78 && size_of::<Row>() == 0x40 && size_of::<Event>() == 0xc8);
    assert!(offset_of!(Record, hash) == 0xc8 && offset_of!(Record, time) == 0xe8);
    assert!(size_of::<IndexMap<User, Slot64>>() == 0x48 && offset_of!(Fees, overrides) == 0xb0);
    #[cfg(timed)]
    assert!(offset_of!(State, fees) == 0x7d8 && offset_of!(State, subs) == 0x968 && offset_of!(State, tracker) == 0x3c58);
    #[cfg(recording)]
    assert!(offset_of!(State, sink) == 0xf58 && offset_of!(State, header) == 0x1310 && offset_of!(State, delay) == 0x1328);
    #[cfg(recording)]
    assert!(offset_of!(State, fees) == 0x1348 && offset_of!(State, subs) == 0x14d8 && offset_of!(State, tracker) == 0x47c8);
    #[cfg(recording)]
    assert!(offset_of!(State, mode) == 0x170a);
};

pub struct Create { name: String }

// Outside this comparison.
unsafe extern "Rust" {
    fn new_user(t: &Tracker, user: User, now: NaiveDateTime) -> Result<User, Error>;
    fn create(t: &mut Tracker, user: User, name: String, volume: u64, now: NaiveDateTime) -> Result<Row, Error>;
    fn fee_state(f: &Fees, user: User) -> FeeState;
}

/// Call boundaries kept by the node.
mod outside {
    use super::*;
    #[inline(never)]
    pub fn rows_of(rows: &IndexMap<User, Vec<Row>>, mut user: User) -> Option<&Vec<Row>> {
        black_box(&mut user);
        black_box(rows.get(&user))
    }
    #[inline(never)]
    pub fn volume(it: impl Iterator<Item = User>, seed: u64, s: &State) -> u64 {
        black_box((s, seed));
        black_box(it.count() as u64)
    }
    #[inline(never)]
    pub fn event_hash(kind: u8, a: u64, b: u64, index: u64) -> Hash {
        assert!(black_box(index) < 1 << 40);
        black_box((kind, a, b));
        black_box([0; 4])
    }
    #[inline(never)]
    pub fn or_default<V: Default>(e: indexmap::map::Entry<'_, User, V>) -> &mut V {
        e.or_default()
    }
    pub fn copy(s: &String) -> String {
        s[..s.len()].to_owned()
    }
    impl Sink {
        #[inline(never)]
        pub fn send(&mut self, delay: bool, now: &DateTime<Utc>, record: Record, header: &Header) {
            black_box((&self.name, delay, now, header));
            black_box(record);
        }
    }
}
use outside::*;

impl State {
    /// The timed router keeps no event log.
    #[cfg(timed)]
    fn log(&mut self, hash: Hash, build: impl FnOnce(Hash) -> Record) {
        let _ = (hash, build);
    }
    #[cfg(recording)]
    fn log(&mut self, hash: Hash, build: impl FnOnce(Hash) -> Record) {
        let State { sink, header, delay, .. } = self;
        if let Some(sink) = sink {
            let delay = *delay;
            let now = Utc::now();
            let record = build(hash);
            sink.send(delay, &now, record, &{ *header });
        }
    }
}

#[inline(never)]
fn create_sub_account(req: &Create, user: &User, s: &mut State) -> Result<Resp, Error> {
    let now = s.clock;
    let sub = unsafe { new_user(&s.tracker, *user, now) }?;
    if s.subs.contains_key(&sub) {
        return Err(Error::Exists(sub));
    }
    let volume = volume(once(*user).chain(rows_of(&s.tracker.rows, *user).into_iter().flatten().map(|r| r.child)), 0, s);
    let row = unsafe { create(&mut s.tracker, *user, copy(&req.name), volume, now) }?;
    let Row { name, child: sub, .. } = row;
    let a = unsafe { fee_state(&s.fees, *user) };
    let b = unsafe { fee_state(&s.fees, sub) };
    if a != b {
        *or_default(s.fees.overrides.entry(sub)) = Some(a);
    }
    or_default(s.subs.entry(sub));
    or_default(s.slots.entry(sub));
    let hash = if s.ctx.tag == 1 { event_hash(s.mode, s.ctx.a, s.ctx.b, 0) } else { [0; 4] };
    let user = *user;
    s.log(hash, |hash| Record { time: now, hash, event: Event::SubAccount { name, user, sub } });
    Ok(Resp::Created(sub))
}

/// Other readers of the same maps in the node.
mod readers {
    use super::*;
    #[inline(never)]
    pub fn peek(f: &Fees, u: &User) -> bool {
        f.overrides.contains_key(u)
    }
}

fn main() {
    black_box(create_sub_account as *const ());
    black_box(readers::peek as *const ());
}
