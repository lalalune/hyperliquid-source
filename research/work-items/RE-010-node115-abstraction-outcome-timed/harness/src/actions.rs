//! The actions behind the wrappers. Only their signatures are modelled.
use crate::abstraction::Asset;
use crate::state::{Kind, Place, State};
use base::{Status, User};
use l1err::L1Error;
use std::hint::black_box;

pub struct VaultTransfer(pub [u64; 6]);
pub struct Withdraw3(pub [u64; 7]);
#[inline(never)]
fn transfer<const GAP: usize>(user: &User, action: &VaultTransfer, s: &mut State<GAP>) -> Result<(), L1Error> {
    if black_box(false) { panic!() }
    black_box((user, action, s));
    black_box(Ok(()))
}
#[inline(never)]
fn withdraw<const GAP: usize>(user: &User, action: &Withdraw3, s: &mut State<GAP>) -> Result<(), L1Error> {
    if black_box(false) { panic!() }
    black_box((action, user, s, 3u8));
    black_box(Ok(()))
}
#[inline(never)]
pub fn vault_transfer<const GAP: usize>(s: &mut State<GAP>, user: User, asset: Asset, kind: &Kind, caller: &User, action: &VaultTransfer) -> Result<(), L1Error> {
    s.with_abstraction(user, asset, kind, |s: &mut State<GAP>| transfer(caller, action, s))
}
#[inline(never)]
pub fn withdraw3<const GAP: usize>(s: &mut State<GAP>, user: User, asset: Asset, kind: &Kind, caller: &User, action: &Withdraw3) -> Result<(), L1Error> {
    s.with_abstraction(user, asset, kind, |s: &mut State<GAP>| withdraw(caller, action, s))
}
#[inline(never)]
pub fn split<const GAP: usize>(s: &mut State<GAP>, user: User, asset: Asset, kind: &Kind, who: &User, id: &u64, amount: u64) -> Result<Result<(), Status>, L1Error> {
    s.split_outcome(user, asset, kind, who, id, amount)
}
/// Varied arguments, so that the stand-ins keep their full signatures.
#[inline(never)]
fn vary<const GAP: usize>(s: &mut State<GAP>, u: &User, k: &Kind, a: Place, b: Place, c: Option<u64>) {
    s.prepare(u, 3, a, k, c.is_some());
    s.refresh(u, 4, a);
    s.update(u, 5, a, b, c).ok();
}
pub fn keep<const GAP: usize>() {
    black_box(vault_transfer::<GAP> as fn(_, _, _, _, _, _) -> _);
    black_box(withdraw3::<GAP> as fn(_, _, _, _, _, _) -> _);
    black_box(split::<GAP> as fn(_, _, _, _, _, _, _) -> _);
    black_box(vary::<GAP> as fn(_, _, _, _, _, _));
}
