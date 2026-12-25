#![forbid(unsafe_code)]
//! hb16 lane harness: hashbrown 0.16.1 (default features: foldhash 0.2 default hasher,
//! inline-more) driven through lru 0.16.3 (which depends on hashbrown ^0.16).
//! Harness types are independently authored; only their layout (20-byte align-1 key hashed
//! with a single `Hasher::write`, 48-byte value) is designed from disassembly evidence.
//! Context notes (affect ThinLTO inlining of hashbrown's shared `fallible_with_capacity` /
//! `prepare_resize` copies into `reserve_rehash`): the cache is built with `unbounded()`
//! (no `with_capacity` caller) and exactly one other hashbrown map type is used in this crate.
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

/// 20-byte key; Hash writes the raw bytes once (no length prefix).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Key20(pub [u8; 20]);
impl Hash for Key20 {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind5 { A, B, C, D, E }

/// 48-byte plain value with a 5-variant niche.
#[derive(Clone, Copy, Debug)]
pub struct Val48 {
    pub a: [u64; 5],
    pub b: u32,
    pub k: Kind5,
}

pub type Cache = lru::LruCache<Key20, Val48>;

pub struct Holder {
    pub cache: Mutex<Cache>,
}

fn key_of(x: &[u8], i: usize) -> Key20 {
    let mut k = [0u8; 20];
    for (j, b) in k.iter_mut().enumerate() {
        *b = x.get((i + j) % x.len().max(1)).copied().unwrap_or(j as u8) ^ (i as u8);
    }
    Key20(k)
}

fn val_of(i: usize) -> Val48 {
    let k = match i % 5 { 0 => Kind5::A, 1 => Kind5::B, 2 => Kind5::C, 3 => Kind5::D, _ => Kind5::E };
    Val48 { a: [i as u64; 5], b: i as u32, k }
}

#[inline(never)]
pub fn op_push(h: &Holder, k: Key20, v: Val48) -> Option<(Key20, Val48)> {
    h.cache.lock().unwrap().push(k, v)
}

#[inline(never)]
pub fn op_peek(h: &Holder, k: &Key20) -> Option<Val48> {
    h.cache.lock().unwrap().peek(k).copied()
}

#[inline(never)]
pub fn run_all(x: &[u8]) -> usize {
    let h = Holder { cache: Mutex::new(lru::LruCache::unbounded()) };
    let mut acc = 0usize;
    for i in 0..x.len() * 3 {
        let k = key_of(x, i);
        if let Some((_, v)) = op_push(&h, k, val_of(i)) { acc += v.b as usize; }
        if let Some(v) = op_peek(&h, &key_of(x, i / 2)) { acc += v.b as usize; }
    }
    let h = core::hint::black_box(h);
    drop(h);
    { let mut m: hashbrown::HashMap<u64, u64> = hashbrown::HashMap::new(); for _ in 0..x.len() { ext0(&mut m, core::hint::black_box(Default::default()), Default::default()); } acc += m.len(); }
    acc += pin_cache_drop();
    core::hint::black_box(acc)
}

#[inline(never)]
pub fn pin_cache_drop() -> usize { core::hint::black_box(core::ptr::drop_in_place::<Mutex<Cache>> as *const () as usize) }

/// The one additional hashbrown map type of this crate.
#[inline(never)]
pub fn ext0(m: &mut hashbrown::HashMap<u64, u64>, k: u64, v: u64) -> usize { m.insert(k, v); m.len() }
