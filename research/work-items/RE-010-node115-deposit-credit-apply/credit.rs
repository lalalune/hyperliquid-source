#![allow(dead_code, improper_ctypes)]
//! Credit of a decided bridge deposit (node 115 0x54ee070 timed copy, 0x54ee690 recording copy).
use events::{record, Event, Hash, Log, Time, User};
use indexmap::IndexMap;
use std::collections::BTreeMap;
use std::hash::RandomState;
use std::hint::black_box as b;
use std::panic::Location;


/// 112 bytes.
#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Nested(Vec<Vec<String>>, String) = 4,
    Lists(BTreeMap<String, Vec<u64>>) = 5,
    Amount(u64) = 0x154,
    Empty = 0x156,
    Last = 0x1a1,
}

/// The finished deposit event key (64 bytes, hash at +0x18).
#[repr(C)]
pub struct EthEvent {
    pub block: u64,
    pub t: u64,
    pub log_index: u64,
    pub hash: Hash,
    pub tag: u8,
}
/// The voted payload: amount in micro USDC and the user.
#[repr(C)]
pub struct Payload {
    pub usd: u64,
    pub user: User,
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Addr(pub User);
pub struct UserRow([u64; 15]);
pub struct SpotRow([u64; 10]);
#[repr(C)]
pub struct Mark {
    p0: [u64; 2],
    pub deposited: i64,
    pub received: i64,
    p1: [u64; 2],
    word: u64,
    p2: u32,
    b0: u8,
    b1: u8,
    pub fee_on_first_send: bool,
    b3: u8,
}
impl Default for Mark {
    fn default() -> Self {
        Mark { p0: [0; 2], deposited: 0, received: 0, p1: [0; 2], word: 0xf6401a, p2: 0, b0: 0, b1: 2, fee_on_first_send: false, b3: 0 }
    }
}
#[repr(C)]
pub struct Dex {
    p0: [u8; 0x60],
    pub users: IndexMap<User, UserRow, RandomState>,
    p1: [u8; 0x400],
    pub total: i64,
    p2: [u8; 0x60],
}
pub type Bridge = [u64; 0x43];
#[cfg(not(recording))]
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    pub now: Time,
    p1: [u8; 0x384],
    pub spot: IndexMap<User, SpotRow, RandomState>,
    p2: [u8; 0x388],
    pub dexes: Vec<Dex>,
    p3: [u8; 0x190],
    pub marks: IndexMap<Addr, Mark, RandomState>,
    p4: [u8; 0x1eb],
    pub log: Log,
    p5: [u8; 4],
    pub bridge: Bridge,
}
/// The recording router: its log sits at +0x7c0 and moves what follows by 0xb70.
#[cfg(recording)]
#[repr(C)]
pub struct State {
    p0: [u8; 0x60],
    pub now: Time,
    p1: [u8; 0x384],
    pub spot: IndexMap<User, SpotRow, RandomState>,
    p2: [u8; 0x388],
    pub log: Log,
    pub dexes: Vec<Dex>,
    p3: [u8; 0x190],
    pub marks: IndexMap<Addr, Mark, RandomState>,
    p4: [u8; 0x1f0],
    pub bridge: Bridge,
}

const _: () = {
    use std::mem::offset_of as at;
    let more = if cfg!(recording) { 0xb70 } else { 0 };
    assert!(at!(State, now) == 0x60 && at!(State, spot) == 0x3f0 && at!(State, dexes) == 0x7c0 + more);
    assert!(at!(State, marks) == 0x968 + more && at!(State, bridge) == 0xba0 + more);
    assert!(at!(State, log) == if cfg!(recording) { 0x7c0 } else { 0xb9b });
    assert!(at!(Dex, users) == 0x60 && at!(Dex, total) == 0x4a8 && size_of::<Dex>() == 0x510);
    assert!(at!(Mark, deposited) == 0x10 && at!(Mark, fee_on_first_send) == 0x3e);
    assert!(size_of::<EthEvent>() == 64 && at!(EthEvent, hash) == 0x18 && size_of::<Error>() == 112);
};

unsafe extern "Rust" {
    fn finish_deposit(bridge: &mut Bridge, event: &EthEvent, payload: &mut Payload, now: &Time) -> bool;
    fn credit_rest();
    fn overflow_event(kind: u8, at: &'static Location<'static>);
}

/// Stand-in for 0x54ef2c0: pay what waits for a new account.
#[inline(never)]
fn release_pending(s: &mut State, mut user: User) {
    b((s, &mut user));
}
/// Stand-in for 0x4472ea0: the account credit.
#[inline(never)]
fn credit(dex: &mut Dex, mut user: User, amount: u64) {
    b((dex, &mut user, amount));
    unsafe { credit_rest() };
}

#[inline]
fn add_i64(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            unsafe { overflow_event(0, Location::caller()) };
            a.saturating_add(b)
        }
    }
}


#[inline]
fn add_to(t: &mut i64, b: i64) {
    let a = *t; match a.checked_add(b) { Some(v) => *t = v, None => { unsafe { overflow_event(0, Location::caller()) }; *t = a.saturating_add(b) } }
}
impl Dex {
    fn deposit(&mut self, user: User, usd: u64) {
        credit(self, user, usd);
        let signed: i64 = usd.try_into().unwrap();
        add_to(&mut self.total, signed);
    }
    fn has_user(&self, user: User) -> bool {
        self.users.contains_key(&user)
    }
}

impl State {
    fn known(&self, user: &User) -> bool {
        self.dexes.iter().any(|d| d.has_user(*user)) || self.has_spot_user(*user)
    }
    fn has_spot_user(&self, user: User) -> bool {
        self.spot.contains_key(&user)
    }
    fn dex_mut(&mut self, i: usize) -> Result<&mut Dex, Error> {
        self.dexes.get_mut(i).ok_or(Error::Empty)
    }
}

pub fn credit_deposit(s: &mut State, event: EthEvent, mut payload: Payload, now: &Time) {
    let usd = payload.usd;
    if !unsafe { finish_deposit(&mut s.bridge, &event, &mut payload, now) } {
        return;
    }
    if !s.known(&payload.user) {
        s.marks.entry(Addr(payload.user)).or_default().fee_on_first_send = true;
        release_pending(s, payload.user);
    }
    let delta = Event::Deposit { usdc: usd as f64 / 1e6 };
    let dex = s.dex_mut(0).unwrap();
    dex.deposit(payload.user, usd);
    record(&s.log, vec![payload.user], s.now, event.hash, delta);
    let key = Addr(payload.user);
    let m = s.marks.entry(key).or_default();
    let cents = (usd / 10_000) as i64;
    m.deposited = add_i64(m.deposited, cents);
    m.received = add_i64(m.received, cents);
}

/// Other users of the same maps, as in the node's crate.
#[inline(never)]
pub fn company_a(s: &mut State, u: &User) -> usize {
    s.marks.entry(Addr(*u)).or_default().deposited = 1;
    s.marks.get_index_of(&Addr(*u)).unwrap_or(0) + s.spot.get_index_of(u).unwrap_or(0) + s.dexes[0].users.get_index_of(u).unwrap_or(0)
}
#[inline(never)]
pub fn company_b(s: &mut State, u: &User) -> usize {
    s.marks.entry(Addr(*u)).or_default().received = 1;
    s.marks.get_index_of(&Addr(*u)).unwrap_or(0) + s.spot.get_index_of(u).unwrap_or(0) + s.dexes[1].users.get_index_of(u).unwrap_or(0)
}

#[inline(never)]
pub fn company_c(s: &mut State, u: &User) {
    s.dexes[0].users.insert(*u, UserRow([0; 15]));
    s.spot.insert(*u, SpotRow([0; 10]));
    b(s.dexes[0].users.swap_remove(u));
    b(s.spot.swap_remove(u));
}

#[inline(never)]
pub fn company_d(s: &mut State, u: User) {
    s.marks.entry(Addr(u)).or_default().b3 = 1;
}

/// Keeps every function above in the library build.
pub fn keep() {
    b(company_d as *const ());
    b(company_c as *const ());
    b(credit_deposit as *const ());
    b(company_a as *const ());
    b(company_b as *const ());
}
