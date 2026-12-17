//! Spot send wrapper: account class, three length checks and an address parse.
#![allow(dead_code, improper_ctypes)]
use std::hint::black_box;
use std::ptr::NonNull;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type User = [u8; 20];
type Check = Result<(), Error>;
#[repr(u16)]
pub enum Error { Other([u128; 6]), Address = 0xbb, Long(*const String) = 0x158, Class = 0x185, Last = 0x1a1 }
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Done = 0xe }

#[repr(C)]
pub struct State { head: [u8; 0x7b8], portfolio: bool, unified: u8 }
#[repr(C)]
pub struct Account { head: [u64; 7], word: u32, class: u8 }
#[repr(C)]
pub struct SpotSend { destination: String, token: String, amount: String, middle: [u64; 4], time: u64 }

/// One pointer to a value that starts with its table. The first table entry drops it.
pub struct ParseError(NonNull<Header>);
pub struct Header { table: &'static Table }
pub struct Table { drop: unsafe fn(NonNull<Header>) }
impl Drop for ParseError {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().table.drop)(self.0) }
    }
}

// Callees outside this comparison.
unsafe extern "Rust" {
    fn parse_user(text: *const u8, len: usize) -> Result<User, ParseError>;
}
#[inline(never)]
fn account(s: &State, mut u: User) -> &Account {
    black_box((s, &mut u));
    black_box(unsafe { &*(s as *const State).cast() })
}
#[inline(never)]
fn spot_send_inner(s: &mut State, u: &User, to: User, token: &str, amount: &String, time: Option<u64>) -> Check {
    black_box((s, u, &to, token, amount, time));
    black_box(Ok(()))
}

/// In its own codegen unit, so ThinLTO inlines these helpers late.
mod checks {
    use super::*;
    pub fn class(s: &State, user: User) -> Check {
        let class = account(s, user).class;
        let ok = if class == 4 { s.portfolio } else { u8::from(class < 3) | s.unified != 0 };
        if ok { Ok(()) } else { Err(Error::Class) }
    }
    pub fn short(text: &String) -> Check {
        if text.len().min(101) == 101 { Err(Error::Long(text)) } else { Ok(()) }
    }
    pub fn address(text: &String) -> Result<User, Error> {
        unsafe { parse_user(text.as_ptr(), text.len()) }.map_err(|_| Error::Address)
    }
}

#[inline(never)]
pub fn spot_send(v: &SpotSend, user: &User, s: &mut State) -> Result<Resp, Error> {
    checks::class(s, *user)?;
    checks::short(&v.destination)?;
    let to = checks::address(&v.destination)?;
    if v.token.len().min(101) == 101 {
        return Err(Error::Long(&v.token));
    }
    if v.amount.len() <= 100 {
        if let Err(e) = spot_send_inner(s, user, to, &v.token, &v.amount, Some(v.time)) {
            return Err(e);
        }
        Ok(Resp::Done)
    } else {
        Err(Error::Long(&v.amount))
    }
}

// A second caller without a time, so that the option stays an argument.
#[inline(never)]
fn without_time(s: &mut State, u: &User, to: User, token: &str, amount: &String) -> Check {
    spot_send_inner(s, u, to, token, amount, None)
}

fn main() {
    black_box((spot_send as *const (), without_time as *const ()));
}
