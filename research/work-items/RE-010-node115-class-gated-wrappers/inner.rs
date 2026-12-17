//! Callees outside this comparison. They only keep the call boundary.
use crate::types::*;
use std::{hint::black_box as b, sync::LazyLock};

unsafe extern "Rust" {
    pub static DEFAULT: LazyLock<Account>;
    pub fn parse(text: *const u8, len: usize) -> Result<User, Opaque>;
}
impl Accounts {
    #[inline(never)]
    pub fn get(&self, u: &User) -> Option<&Account> {
        b((self, u));
        b(Some(unsafe { &*(self as *const Self).cast() }))
    }
}
#[inline(never)]
pub fn account(s: &State, mut u: User) -> &Account {
    b((s, &mut u));
    b(unsafe { &*(s as *const State).cast() })
}
#[inline(never)]
pub fn usd_inner(s: &mut State, u: &User, to: String, amount: &String, time: u64) -> Check {
    b((s, u, &to, amount, time));
    b(Ok(()))
}
#[inline(never)]
pub fn sub_inner(s: &mut State, u: &User, v: &SubTransfer) -> Check {
    b((s, u, v));
    b(Ok(()))
}
#[inline(never)]
pub fn convert(v: &Deploy) -> Deploy {
    b(v);
    b(Deploy([1; 20]))
}
#[inline(never)]
pub fn deploy_inner(s: &mut State, u: &User, v: Deploy) -> Reply {
    b((s, u, &v));
    b(Ok(Resp::Done))
}
#[inline(never)]
pub fn class_transfer_inner(s: &mut State, u: &User, amount: u64, flag: bool) -> Check {
    b((s, u, amount, flag));
    b(Ok(()))
}
#[inline(never)]
pub fn sub_spot_inner(s: &mut State, u: &User, v: &SubSpotTransfer) -> Check {
    b((s, u, v));
    b(Ok(()))
}
#[inline(never)]
pub fn send_inner(
    s: &mut State, u: &User, mut to: User, first: &str, second: &String, number: Option<u64>,
) -> Check {
    b((s, u, &mut to, first, second, number));
    b(Ok(()))
}
