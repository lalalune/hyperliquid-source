#![allow(dead_code)]

mod fallback;
mod schema;
use schema::*;
pub type Account = [u8; 20];
pub struct Sig {
    addr: usize, // expected base
    slot: usize,
    suffix: usize,
    typed: Check,
    agent: Reply,
    calls: std::cell::Cell<(u8, u8)>,
}
#[repr(C)]
pub struct Suffix {
    pre: [u8; 16],
    nonce: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16, align(16))]
pub enum Failure {
    First([u8; 110]) = 0,
    BadNonce(bool) = 96,
    Last([u8; 110]) = 417,
}
type Reply = Result<Account, Failure>;
type Check = Result<Option<Account>, Failure>;

#[inline(never)]
fn agent(act: &Act, chain: u8, suf: &Suffix, sig: &Sig) -> Reply {
    assert_eq!(act as *const _ as usize, sig.addr);
    assert_eq!(chain, 3);
    assert_eq!(suf as *const _ as usize, sig.suffix);
    let (x, y) = sig.calls.get();
    assert_eq!(y, 0);
    sig.calls.set((x, y + 1));
    sig.agent
}
fn checked(i: usize, addr: usize, chain: u8, suf: &Suffix, sig: &Sig) -> Check {
    assert_eq!(addr, sig.addr + 8);
    assert_eq!(i, sig.slot);
    assert_eq!(chain, 3);
    assert_eq!(suf as *const _ as usize, sig.suffix);
    let (x, y) = sig.calls.get();
    assert_eq!(y, 0);
    sig.calls.set((x + 1, y));
    sig.typed
}
