//! Handler that checks the caller's account class, the token index and the amount, then starts a transfer.
#![allow(dead_code, improper_ctypes)]
use std::cell::UnsafeCell;
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Token(u64) = 0xfa,
    Amount(u64) = 0x154,
    Class = 0x18a,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Rows(Vec<Check>) = 0,
    Wide([u128; 7]) = 1,
    Done = 0xe,
}

impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        b::<fn(&mut Error)>(|e: &mut Error| {
            b(e);
        })(self);
    }
}

use ext::*;
const MAP: usize = if cfg!(recording) { 0x14d8 } else { 0x968 };
pub struct Accounts(Account);
impl Accounts {
    #[inline(never)]
    fn get(&self, user: &User) -> Option<&Account> {
        b(user);
        b(Some(&self.0))
    }
}
#[repr(C)]
pub struct State {
    p0: [u8; 0xa8],
    tokens: Vec<[u64; 43]>,
    p1: [u8; 0x6f8],
    flag: bool,
    p2: [u8; MAP - 0x7b9],
    accounts: Accounts,
}

#[repr(C)]
pub struct Request {
    token: u64,
    amount: u64,
    to: User,
}
pub enum Kind {
    A(u64),
    B(u64),
    C(u64),
    D,
}
/// 200 bytes. rustc orders the fields; the cell only hides the tag's spare values from it.
pub struct Transfer {
    from: User,
    to: User,
    token: u64,
    amount: u64,
    last: Option<User>,
    first: Option<u64>,
    extra: UnsafeCell<Option<[u64; 10]>>,
    kind: Kind,
}
pub struct Receipt {
    bytes: Vec<u8>,
    rest: [u64; 2],
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, accounts) == MAP);
    assert!(at!(State, tokens) == 0xa8 && at!(State, flag) == 0x7b8 && at!(Account, class) == 0x3c);
    assert!(
        at!(Transfer, first) == 0 && at!(Transfer, kind) == 0x10 && at!(Transfer, token) == 0x20
    );
    assert!(
        at!(Transfer, amount) == 0x28
            && at!(Transfer, extra) == 0x30
            && at!(Transfer, from) == 0x88
    );
    assert!(
        at!(Transfer, to) == 0x9c && at!(Transfer, last) == 0xb0 && size_of::<Transfer>() == 200
    );
    assert!(size_of::<Error>() == 112 && size_of::<Result<Receipt, Error>>() == 112);
};

/// Stand-ins for callees outside this comparison.
mod callees {
    use super::*;
    #[cfg(recording)]
    pub use recording_transfer as transfer;
    #[cfg(not(recording))]
    pub use timed_transfer as transfer;
    #[cfg(recording)]
    #[inline(never)]
    pub fn recording_transfer(s: &mut State, t: &Transfer) -> Result<Receipt, Error> {
        b((s, t));
        b(Ok(Receipt {
            bytes: vec![],
            rest: [0; 2],
        }))
    }
    #[cfg(not(recording))]
    #[inline(never)]
    pub fn timed_transfer(s: &mut State, t: &Transfer) -> Result<Receipt, Error> {
        b((s, t));
        b(Ok(Receipt {
            bytes: vec![],
            rest: [0; 2],
        }))
    }
    #[inline(never)]
    pub fn is_system(kind: u8, user: &User) -> bool {
        b((kind, user));
        b(true)
    }
    pub static SYSTEM: User = [0x22; 20];
}
use callees::*;

const LIMIT: u64 = u64::MAX / 20;

fn class(s: &State, user: User) -> Class {
    s.accounts.get(&user).unwrap_or(&*DEFAULT).class
}

// `refused`, `run` and `build` are generic over their parts, so rustc leaves them to LLVM. Inlined earlier,
// the flag test becomes `cmp byte, 0` and the copies of `from` and `to` change order.

fn refused(
    s: &State,
    class: Class,
    hit: impl FnOnce(Class) -> bool,
    flag: impl FnOnce(&State) -> bool,
) -> bool {
    hit(class) && !flag(s)
}
fn run<S, T, R, E>(
    s: S,
    t: T,
    start: impl FnOnce(S, T) -> Result<R, E>,
    note: impl FnOnce(),
) -> Result<(), E> {
    let result = start(s, t);
    if result.is_err() {
        note();
    }
    result?;
    Ok(())
}

fn known(s: &State, token: u64) -> Check {
    if token < s.tokens.len() as u64 {
        Ok(())
    } else {
        Err(Error::Token(token))
    }
}
fn small(amount: u64) -> Check {
    if amount < LIMIT {
        Ok(())
    } else {
        Err(Error::Amount(amount))
    }
}
fn note(user: &User) {
    if *user != SYSTEM {
        is_system(0, user);
    }
}
fn build(
    from: impl FnOnce() -> User,
    to: impl FnOnce() -> User,
    token: u64,
    amount: u64,
) -> Transfer {
    let extra = UnsafeCell::new(None);
    Transfer {
        first: None,
        kind: Kind::D,
        token,
        amount,
        extra,
        from: from(),
        to: to(),
        last: None,
    }
}

pub fn send(v: &Request, caller: &User, s: &mut State) -> Reply {
    let Request { token, amount, to } = v;
    if refused(s, class(s, *caller), |c| c == 4, |s| s.flag) {
        return Err(Error::Class);
    }
    let token = *token;
    known(s, token)?;
    small(*amount)?;
    let amount = *amount;
    let t = build(|| *caller, || *to, token, amount);
    run(s, &t, transfer, || note(caller))?;
    Ok(Resp::Done)
}

fn main() {
    b(send as *const ());
}
