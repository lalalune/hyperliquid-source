// Offline layout hypotheses. Rust chooses all offsets and instructions.
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key<const N: usize>([u8; N]);

impl<const N: usize> Hash for Key<N> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

#[derive(Default)]
struct Nested {
    inner: IndexMap<u64, (String, [u64; 4])>,
    _value: u64,
}

#[inline(never)]
fn exercise<K: Copy + Eq + Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

fn main() {
    let mut outer = IndexMap::<Key<20>, Nested>::new();
    let key = black_box(Key([0; 20]));
    exercise(black_box(&mut outer), &key);
    exercise(black_box(&mut IndexMap::<Key<20>, [u64; 28]>::new()), &key);
    exercise(&mut outer.entry(key).or_default().inner, black_box(&42));
    exercise(
        black_box(&mut IndexMap::<u64, (Vec<u64>, [u64; 4])>::new()),
        black_box(&42),
    );
    exercise(
        black_box(&mut IndexMap::<u64, (bool, [u64; 6])>::new()),
        black_box(&42),
    );
    exercise(
        black_box(&mut IndexMap::<u64, [u64; 7]>::new()),
        black_box(&42),
    );
    exercise(
        black_box(&mut IndexMap::<u32, [u64; 7]>::new()),
        black_box(&42),
    );
    exercise(
        black_box(&mut IndexMap::<u64, [u64; 13]>::new()),
        black_box(&42),
    );
    exercise(
        black_box(&mut IndexMap::<u64, [u64; 2]>::new()),
        black_box(&42),
    );
    exercise(
        black_box(&mut IndexMap::<Key<16>, [u64; 8]>::new()),
        &black_box(Key([0; 16])),
    );
}
