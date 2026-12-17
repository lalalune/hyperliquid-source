#![allow(dead_code)]
mod fallback;
mod schema;
use schema::*;
pub type Account = [u8; 20];
pub struct Sig {
    addr: usize, // expected base
    slot: usize,
    typed: Check,
    agent: Reply,
    calls: std::cell::Cell<(u8, u8)>,
}
pub type Suffix = [u8; 45];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16, align(16))]
pub enum Failure {
    First([u8; 110]) = 0,
    Last([u8; 110]) = 417,
}
type Reply = Result<Account, Failure>;
type Check = Result<Option<Account>, Failure>;
type Bundle<'a> = (
    &'a Account,
    &'a Account,
    &'a &'a Act,
    &'a u8,
    &'a Suffix,
    &'a Sig,
);
#[inline(never)]
fn finish(x: Option<Account>, args: Bundle<'_>) -> Reply {
    fallback::payload_signer(x, args, |args| {
        agent((*args.0, *args.1, *args.2), *args.3, args.4, args.5)
    })
}

#[inline(never)]
fn agent(pair: (Account, Account, &Act), chain: u8, suf: &Suffix, sig: &Sig) -> Reply {
    assert_eq!(pair.0, [21; 20]);
    assert_eq!(pair.1, [41; 20]);
    assert_eq!(pair.2 as *const _ as usize, sig.addr);
    assert_eq!(chain, 3);
    assert_eq!(suf, &[12; 45]);
    let (x, y) = sig.calls.get();
    sig.calls.set((x, y + 1));
    sig.agent
}
fn checked(
    i: usize,
    addr: usize,
    chain: u8,
    a: &Account,
    b: &Account,
    suf: &Suffix,
    sig: &Sig,
) -> Check {
    assert_eq!(addr, sig.addr + 8);
    assert_eq!(i, sig.slot);
    assert_eq!(a, &[21; 20]);
    assert_eq!(b, &[41; 20]);
    assert_eq!(chain, 3);
    assert_eq!(suf, &[12; 45]);
    let (x, y) = sig.calls.get();
    sig.calls.set((x + 1, y));
    sig.typed
}
