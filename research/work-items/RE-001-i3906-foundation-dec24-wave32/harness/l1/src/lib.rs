//! The caller's crate: the order book, the exchanges and the price steps. MIT.
#![allow(dead_code)]
use ch::{clearinghouse, l1_map, terms, users};
mod dex_registry;
mod other;
mod ticks;
mod triggered;

/// Keeps the function and the other users of its helpers. Build device.
#[inline(never)]
pub fn keep() -> usize {
    triggered::Book::triggered as usize
        ^ other::other as usize
        ^ users::fill as usize
        ^ users::all as usize
        ^ other::order::<3> as usize
        ^ other::order::<4> as usize
}
