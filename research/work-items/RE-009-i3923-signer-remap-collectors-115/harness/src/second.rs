//! A second caller of the collector in a module of its own.
use crate::{Vote, by_address, l1_map::Rows};
use registry::{Address, Key, Registry};

#[inline(never)]
pub fn second(tag: u32, rows: Rows<Key, Vote>, registry: &Registry, epoch: &u64) -> (u32, Vec<(Address, Vote)>) {
    (tag, by_address(rows, registry, epoch))
}

#[cfg(feature = "second_set")]
#[inline(never)]
pub fn unrelated(x: &mut [u64]) -> u64 {
    let mut s = 0u64;
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    s
}
