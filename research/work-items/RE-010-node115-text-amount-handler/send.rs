//! Handler that takes its amount as text, may act for another account, checks the account class and starts the action.
#![allow(dead_code, improper_ctypes)]
use std::collections::BTreeMap;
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
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Long(*const String) = 0x158,
    Class = 0x185,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Rows(Vec<Check>) = 0,
    Wide([u128; 7]) = 1,
    Done = 0xe,
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class { A, B, C, D, E }
#[repr(C)]
pub struct Account { head: [u64; 7], word: u32, class: Class }
#[repr(C)]
pub struct State { p0: [u8; 0x7b8], first: bool, second: bool, p1: [u8; 0x4000] }
#[repr(C)]
pub struct Request { text: String, rest: [u64; 5], flag: bool }
pub struct Parsed { amount: u64, other: Option<User> }

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, first) == 0x7b8 && at!(Account, class) == 0x3c && at!(Request, flag) == 0x40);
    assert!(size_of::<Error>() == 112 && size_of::<Reply>() == 128);
};

unsafe extern "Rust" {
    fn parse(text: &str) -> Result<Parsed, Error>;
}

/// Stand-ins for callees outside this comparison.
mod callees {
    use super::*;
    #[inline(never)]
    pub fn account<'a>(s: &'a State, user: &User) -> &'a Account {
        b(user);
        b(unsafe { &*(s as *const State).cast() })
    }
    #[inline(never)]
    pub fn inner(s: &mut State, user: &User, amount: u64, flag: bool) -> Check {
        b((s, user, amount, flag));
        b(Ok(()))
    }
}
use callees::*;

/// Stand-in that, like the node's callee, only reads both addresses. LLVM must see that, or it copies `other`.
#[inline(never)]
fn owner(s: &State, user: &User, other: &User) -> Result<User, Error> {
    if b(s).p0[3] == other[4] || user == other { Err(Error::Class) } else { Ok(*other) }
}

mod gate {
    use super::*;
    fn allowed(s: &State, user: User) -> bool {
        let class = account(s, &user).class;
        if class == Class::E { s.first } else { s.second || class < Class::D }
    }
    pub fn class(s: &State, user: User) -> Check {
        if allowed(s, user) { Ok(()) } else { Err(Error::Class) }
    }
    pub fn short(text: &String) -> Check {
        if text.len().min(101) == 101 { Err(Error::Long(text)) } else { Ok(()) }
    }
}

fn change(s: &State, user: &mut User, other: &User) -> Check {
    *user = owner(s, user, other)?;
    Ok(())
}

pub fn send(v: &Request, mut user: User, s: &mut State) -> Reply {
    gate::short(&v.text)?;
    let Parsed { amount, other } = unsafe { parse(&v.text) }?;
    if let Some(other) = other {
        change(s, &mut user, &other)?;
    }
    gate::class(s, user)?;
    inner(s, &user, amount, v.flag)?;
    Ok(Resp::Done)
}

fn main() {
    b(send as *const ());
}
