#![allow(dead_code)]
use std::hint::black_box as b;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(all(upper, recording))]
const MAP: usize = 0x14d8;
#[cfg(all(upper, not(recording)))]
const MAP: usize = 0x968;
type User = [u8; 20];
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Disabled = 0x108,
    Class = 0x185,
    Invalid(&'static str) = 0x191,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Wide([u128; 7]),
    Done = 14,
}
type Check = Result<(), Error>;
type Reply = Result<Resp, Error>;
#[repr(C)]
pub struct State {
    p0: [u64; 27],
    meta: [u8; 0x2aa - 0xd8],
    enabled: bool,
    p1: [u8; 0x7b8 - 0x2ab],
    portfolio: bool,
    unified: u8,
    #[cfg(not(upper))]
    p2: [u8; 0x42ac - 0x7ba],
    #[cfg(upper)]
    p2: [u8; MAP - 0x7ba],
    #[cfg(upper)]
    map: [u64; 20],
    #[cfg(upper)]
    rem: [u8; 0x42ac - 0x968 - 160],
    disabled: bool,
}
#[repr(C)]
pub struct Account {
    head: [u64; 7],
    word: u32,
    class: u8,
}
#[repr(C)]
pub struct Request {
    name: String,
    action: [u64; 32],
}
#[cfg(not(test))]
extern "Rust" {
    fn lookup(meta: &[u8; 0x2aa - 0xd8], caller: &User, r: &Request) -> Result<User, Error>;
}
mod zero {
    pub static ZERO: super::User = [0; 20];
}
use zero::ZERO;
#[cfg(all(upper, not(test)))]
extern "Rust" {
    static EMPTY: std::sync::LazyLock<Account>;
}
#[cfg(all(upper, not(test)))]
#[inline(never)]
fn account<'a>(map: &'a [u64; 20], user: &User) -> Option<&'a Account> {
    b((map, user));
    b(None)
}
#[cfg(all(not(upper), not(test)))]
#[inline(never)]
fn account<'a>(s: &'a State, user: &User) -> &'a Account {
    b((s, user));
    static EMPTY: Account = Account {
        head: [0; 7],
        word: 0,
        class: 0,
    };
    b(&EMPTY)
}
#[cfg(not(test))]
#[inline(never)]
fn finish(s: &mut State, mut user: User, r: &[u64; 32]) -> Check {
    b((s, &mut user, r));
    b(Ok(()))
}
#[cfg(test)]
include!("cases.rs");
fn main() {
    b(deploy as *const ());
}
mod auth {
    use super::*;
    pub fn auth(s: &State, r: &Request, caller: &User) -> Result<User, Error> {
        let user = unsafe { lookup(&s.meta, caller, r) }?;
        if user != ZERO && !s.enabled {
            return Err(Error::Invalid("deployment disabled"));
        }
        Ok(user)
    }
}
use auth::auth;
// The short key scope affects the order of the account argument stores.
pub fn validate(s: &State, r: &Request, caller: &User) -> Result<User, Error> {
    if s.disabled {
        return Err(Error::Disabled);
    }
    let user = {
        let key = auth(s, r, caller)?;
        key
    };
    #[cfg(upper)]
    #[cfg_attr(test, allow(unused_unsafe))]
    let c = account(&s.map, &user).unwrap_or(unsafe { &*EMPTY }).class;
    #[cfg(not(upper))]
    let c = account(s, &user).class;
    if !(if c == 4 {
        s.portfolio
    } else {
        #[cfg(not(upper))]
        {
            u8::from(c < 3) | s.unified != 0
        }
        #[cfg(upper)]
        {
            (if s.unified != 0 {
                true
            } else {
                std::hint::cold_path();
                false
            }) || c < 3
        }
    }) {
        return Err(Error::Class);
    }
    Ok(user)
}
pub fn deploy(r: &Request, caller: &User, s: &mut State) -> Reply {
    let user = validate(s, r, caller)?;
    finish(s, user, &r.action)?;
    Ok(Resp::Done)
}
