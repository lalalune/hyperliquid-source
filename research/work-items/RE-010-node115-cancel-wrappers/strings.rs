//! Wrappers that clone one string. The sources follow the direct and timed copies.
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
type Check = Result<(), Error>;
type Reply = Result<Resp, Error>;
#[repr(u16)]
pub enum Error { Other([u128; 6]), Long(*const String) = 0x158, Last = 0x1a1 }
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Done = 0xe }

mod text {
    pub fn copy(s: &String) -> String {
        s[..s.len()].to_owned()
    }
}

#[repr(C)]
pub struct Liquidator { dex: String, order: Order }
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Order { amount: u64, deposit: bool }
impl Clone for Liquidator {
    #[inline]
    fn clone(&self) -> Self {
        let dex = text::copy(&self.dex);
        Self { dex, order: self.order }
    }
}

// Callees outside this comparison.
#[inline(never)]
fn stream_inner(s: &mut u64, mut u: User, name: String) -> Check {
    black_box((s, &mut u, name));
    black_box(Ok(()))
}
#[inline(never)]
fn display_inner(s: &mut u64, u: &User, name: String) -> Check {
    black_box((s, u, name, 1));
    black_box(Ok(()))
}
#[inline(never)]
fn liquidator_inner(s: &mut u64, u: &User, v: Liquidator) -> Check {
    black_box((s, u, &v.dex, &v.order.amount, &v.order.deposit));
    black_box(Ok(()))
}

pub fn stream(v: &String, user: &User, s: &mut u64) -> Reply {
    stream_inner(s, *user, text::copy(v))?;
    Ok(Resp::Done)
}

pub fn display_name(v: &String, user: &User, s: &mut u64) -> Reply {
    if v.len().min(101) == 101 {
        return Err(Error::Long(v));
    }
    let name = text::copy(v);
    if let Err(e) = display_inner(s, user, name) {
        return Err(e);
    }
    Ok(Resp::Done)
}

pub fn liquidator(v: &Liquidator, user: &User, s: &mut u64) -> Reply {
    liquidator_inner(s, user, v.clone())?;
    Ok(Resp::Done)
}

fn main() {
    black_box((stream as *const (), display_name as *const (), liquidator as *const ()));
}
