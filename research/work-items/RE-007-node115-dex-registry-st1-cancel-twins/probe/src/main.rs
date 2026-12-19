#![allow(dead_code)]
//! Clean-room probe for node 115 0x5aed910 (dex_registry, issue 3920, MIT).
#[cfg(not(sys_alloc))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod err;
mod clearinghouses;
mod perp_dex;
mod oracle;
mod tracker;
mod ex;
mod cancel;
mod ucancel;
pub use err::*;

fn main() {
    let st: &mut clearinghouses::St2 = unsafe { &mut *core::hint::black_box(8 as *mut clearinghouses::St2) };
    let u: &tracker::User = unsafe { &*core::hint::black_box(16 as *const tracker::User) };
    let a: tracker::Arg = unsafe { core::ptr::read(core::hint::black_box(32 as *const tracker::Arg)) };
    core::hint::black_box(ex::ex_apply(u, a, st).is_ok());
    core::hint::black_box(cancel::sweep as fn(&clearinghouses::St2, &tracker::User, usize, u64, u8, bool));
    core::hint::black_box(cancel::asset_key as fn(&clearinghouses::St2, &usize, u32) -> Result<u64, L1Err>);
    ucancel::cancel_user_orders(st, u, core::hint::black_box(ucancel::all_target()), core::hint::black_box(3), core::hint::black_box(true));
    let v: Option<Vec<u32>> = core::hint::black_box(None);
    core::hint::black_box(cancel::dispatch(st, u, core::hint::black_box(3), v));
    #[cfg(not(no_company))]
    ex::drop_err(L1Err::Msg(String::new()));
}
