//! RE-010 #3924. Arm 61 in the central, timed and recording #115 routers.
//! Only withdraw is compared. The unlinked build declares the three downstream
//! operations and a per-category product boundary. Replay supplies Rust fixtures.
//! The entry uses the same error envelope as RE-010-node115-exchange-token-action.
//! All addresses and layout assertions are for the compiler pinned in census.py.
#![allow(dead_code, improper_ctypes)]
#[cfg(not(replay))]
use std::hint::black_box as b;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type User = [u8; 20];
// Nontrivial owned variants preserve the two distinct error cleanup edges.
#[repr(u16)]
pub enum Error {
    Zero = 0,
    Amount = 0x31,
    Boxed(Box<dyn Fn()>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    Product = 0xc5,
    NoToken = 0x10a,
    Locked = 0x141,
    Balance = 0x142,
    Full = 0x143,
    Text(String) = 0x160,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}
type Done = Result<(), Error>;
#[repr(C)]
struct Header {
    prefix: [u64; 12],
    time: [u32; 3],
}
#[repr(C)]
pub struct State {
    head: Header,
    space: [u8; 16],
    native: Option<u64>,
    context: [u64; 230],
    #[cfg(recording)]
    log: [u8; 0xb70],
    tail: [u8; 0x3da],
    chain: u8,
    spare: [u8; 0x1ed],
    staking: [u64; 50],
}
#[cfg(recording)]
/// The event logger at 0x51fc750 consumes the capture by value.
struct Event<'a> {
    state: &'a Header,
    chain: u8,
    user: User,
    amount: u64,
    flag: bool,
    token: u64,
    context: &'a [u64; 230],
}
#[cfg(replay)]
include!("cases.rs");
#[cfg(not(replay))]
extern "Rust" {
    fn product(
        owner: &State,
        user: &User,
        i: usize,
        category: u8,
        flag: bool,
    ) -> Result<u64, Error>;
    fn report(kind: u32, loc: &'static std::panic::Location<'static>);
    fn queue(
        staking: &mut [u64; 50],
        chain: u8,
        user: User,
        amount: u64,
        required: u64,
        now: [u32; 3],
    ) -> Done;
    #[cfg(recording)]
    fn record(log: &mut [u8; 0xb70], ev: Event<'_>);
}
#[repr(C)]
struct Cursor<'a> {
    category: &'a u8,
    owner: &'a State,
    user: &'a User,
    flag: &'a bool,
    front: usize,
    back: usize,
}
impl Iterator for Cursor<'_> {
    type Item = Result<u64, Error>;
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = 4usize.saturating_sub(self.front + self.back);
        (n, Some(n))
    }
    fn next(&mut self) -> Option<Self::Item> {
        if self.front + self.back >= 4 {
            return None;
        }
        let i = self.front;
        self.front += 1;
        Some(unsafe { product(self.owner, self.user, i, *self.category, *self.flag) })
    }
}

/// The four cursor products must all be collected before the first addition.
fn required(owner: &State, user: &User) -> Result<Vec<u64>, Error> {
    let user = *user;
    let category = 4;
    let flag = false;
    let cursor = Cursor {
        category: &category,
        owner,
        user: &user,
        flag: &flag,
        front: 0,
        back: 0,
    };
    cursor.collect()
}
fn total(values: Vec<u64>) -> u64 {
    values.into_iter().fold(0u64, |a, v| {
        if let Some(x) = a.checked_add(v) {
            x
        } else {
            unsafe { report(0, std::panic::Location::caller()) };
            a.saturating_add(v)
        }
    })
}
#[inline(never)]
pub fn withdraw(s: &mut State, u: &User, amount: u64) -> Done {
    let _token = s.native.ok_or(Error::NoToken)?;
    if amount == 0 {
        return Err(Error::Amount);
    }
    let total = total(required(s, u)?);
    #[inline(always)]
    fn request(
        staking: &mut [u64; 50],
        chain: u8,
        u: &User,
        amount: u64,
        total: u64,
        now: [u32; 3],
    ) -> Done {
        unsafe { queue(staking, chain, *u, amount, total, now) }
    }
    request(&mut s.staking, s.chain, u, amount, total, s.head.time)?;
    #[cfg(recording)]
    unsafe {
        let e = Event {
            state: &s.head,
            chain: s.chain,
            user: *u,
            amount,
            flag: false,
            token: _token,
            context: &s.context,
        };
        record(&mut s.log, e)
    };
    Ok(())
}
#[cfg(not(replay))]
fn main() {
    b(withdraw as *const ());
    b(drop::<Error> as *const ());
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Done>() == 112);
    assert!(offset_of!(State, native) == 0x80 && offset_of!(State, context) == 0x90);
    assert!(offset_of!(Header, time) == 0x60);
    let delta = if cfg!(recording) { 0xb70 } else { 0 };
    assert!(offset_of!(State, chain) == 0xb9a + delta);
    assert!(offset_of!(State, staking) == 0xd88 + delta);
    #[cfg(recording)]
    {
        assert!(offset_of!(State, log) == 0x7c0);
        assert!(size_of::<Event>() == 56);
        assert!(offset_of!(Event, amount) == 0 && offset_of!(Event, token) == 8);
        assert!(offset_of!(Event, state) == 16 && offset_of!(Event, context) == 24);
        assert!(
            offset_of!(Event, user) == 32
                && offset_of!(Event, chain) == 52
                && offset_of!(Event, flag) == 53
        );
    }
};
