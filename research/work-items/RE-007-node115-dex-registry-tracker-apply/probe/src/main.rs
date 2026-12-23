#![allow(dead_code)]
//! Clean-room probe for node 115 0x5aed910 (dex_registry, issue 3920, MIT).
mod err;
mod clearinghouses;
mod perp_dex;
mod oracle;
mod tracker;
mod ex;
pub use err::*;

fn main() {
    let st: &mut clearinghouses::St2 = unsafe { &mut *core::hint::black_box(8 as *mut clearinghouses::St2) };
    let u: &tracker::User = unsafe { &*core::hint::black_box(16 as *const tracker::User) };
    let a: tracker::Arg = unsafe { core::ptr::read(core::hint::black_box(32 as *const tracker::Arg)) };
    core::hint::black_box(ex::ex_apply(u, a, st).is_ok());
    #[cfg(not(no_company))]
    ex::drop_err(L1Err::Msg(String::new()));
}
