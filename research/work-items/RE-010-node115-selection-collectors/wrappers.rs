//! Two router wrappers. `T` selects the direct or the timed copy.
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
type Reply = Result<Resp, Error>;
#[repr(u16)]
pub enum Error { Other([u128; 6]), Class = 0x185, Last = 0x1a1 }
#[repr(u8)]
pub enum Resp { Wide([u128; 7]) = 0, Done = 0xe }

#[repr(C)]
pub struct State { head: [u8; 0x7b8], portfolio: bool, unified: u8 }
#[repr(C)]
pub struct Account { head: [u64; 7], word: u32, class: u8 }

/// In its own codegen unit, so the copy is inlined by ThinLTO rather than before it.
mod text {
    /// The slice keeps the capacity equal to the length without a layout check.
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
#[repr(C)]
pub struct SubTransfer { head: u64, sub: User }

// Callees outside this comparison.
#[inline(never)]
fn liquidator_inner<const T: bool>(s: &mut State, u: &User, v: Liquidator) -> Result<(), Error> {
    black_box((T, s, u, &v.dex, &v.order.amount, &v.order.deposit));
    black_box(Ok(()))
}
#[inline(never)]
fn sub_inner(s: &mut State, u: &User, v: &SubTransfer) -> Result<(), Error> {
    black_box((s, u, v));
    black_box(Ok(()))
}
#[inline(never)]
fn account(s: &State, mut u: User) -> &Account {
    black_box((s, &mut u));
    black_box(unsafe { &*(s as *const State as *const Account) })
}

fn allowed(s: &State, user: User) -> bool {
    let class = account(s, user).class;
    if class == 4 { s.portfolio } else { u8::from(class < 3) | s.unified != 0 }
}

pub fn liquidator<const T: bool>(v: &Liquidator, user: &User, s: &mut State) -> Reply {
    liquidator_inner::<T>(s, user, v.clone())?;
    Ok(Resp::Done)
}

pub fn sub_transfer(v: &SubTransfer, user: &User, s: &mut State) -> Reply {
    if !allowed(s, *user) || !allowed(s, v.sub) {
        return Err(Error::Class);
    }
    sub_inner(s, user, v)?;
    Ok(Resp::Done)
}

fn main() {
    black_box((liquidator::<false> as *const (), liquidator::<true> as *const (), sub_transfer as *const ()));
}
