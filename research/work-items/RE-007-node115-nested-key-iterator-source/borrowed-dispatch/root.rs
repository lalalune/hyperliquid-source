use dispatch::{Pending, State};
use std::{cmp::Reverse, collections::BinaryHeap};
mod cb {
    use super::*;
    unsafe extern "Rust" {
        fn visitor(state: &mut State, addr: &Address, key: u64, tag: &mut u64, a: u64, b: u64);
    }
    #[inline(never)]
    pub fn call(state: &mut State, addr: &Address, key: u64, tag: &mut u64, a: u64, b: u64) {
        unsafe { visitor(state, addr, key, tag, a, b) }
    }
}
#[unsafe(no_mangle)]
pub fn route(state: &mut State, wanted: u64, a: u64, b: u64) {
    dispatch::dispatch(state, wanted, a, b, |s, address, key, tag, x, y| {
        cb::call(s, address, key, tag, x, y)
    });
}
type Q = BinaryHeap<Reverse<Pending>>;
pub static POP: fn(&mut Q) -> Option<Reverse<Pending>> = Q::pop;
pub static PUSH: fn(&mut Q, Reverse<Pending>) = Q::push;
