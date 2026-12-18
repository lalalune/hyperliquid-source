//! MIT, node 115, compile-only. Rows adapted from RE-010-i3919-exchange-vote-outcomes.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone)]
struct Tier(Usd, Usd, Usd, std::num::NonZeroU8);
#[derive(Clone, Copy)]
struct Usd(u64);
#[derive(Clone)]
struct Table(String, Map<Usd, Tier>, u64);
#[derive(Clone)]
struct Asset(u8, Coin, std::num::NonZeroU32, Mode);
#[derive(Clone)]
struct Coin(String);
#[derive(Clone)]
enum Mode {
    Normal,
    NoCross,
    StrictIsolated,
}
#[derive(Clone)]
enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[derive(Clone)]
struct PerpMeta(Rows<Asset>, u64, Wrap, u64, Name);
#[derive(Clone)]
struct Name(String);
#[derive(Clone)]
struct Wrap(Map<std::num::NonZeroU32, Table>);
#[inline(never)]
fn duplicate(batch: &PerpMeta) -> PerpMeta {
    batch.clone()
}
#[unsafe(no_mangle)]
fn caller(batch: &PerpMeta) -> PerpMeta {
    duplicate(batch)
}
fn main() {
    std::hint::black_box(Rows::<Asset>::clone as *const ());
    std::hint::black_box(caller as *const ());
}
pub struct Rows<T>(pub Vec<T>);

impl<T: Clone> Clone for Rows<T> {
    #[inline(never)]
    fn clone(&self) -> Self {
        let rows = self.0.as_slice();
        // SAFETY: A valid slice spans at most isize::MAX bytes. ZST slices need no bound.
        unsafe {
            std::hint::assert_unchecked(
                size_of::<T>() == 0 || rows.len() <= isize::MAX as usize / size_of::<T>(),
            );
        }
        Self(rows.to_vec())
    }
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Asset>() == 32 && offset_of!(Asset, 0) == 29 && offset_of!(Asset, 3) == 28);
    assert!(size_of::<Tier>() == 32 && offset_of!(Tier, 3) == 24);
    assert!(size_of::<Table>() == 64 && offset_of!(Table, 1) == 24);
    assert!(size_of::<PerpMeta>() == 96 && offset_of!(PerpMeta, 1) == 80);
    assert!(offset_of!(PerpMeta, 2) == 48 && offset_of!(PerpMeta, 3) == 88);
    assert!(offset_of!(PerpMeta, 4) == 24);
};
