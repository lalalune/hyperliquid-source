// Offline compiler instantiations only. No application key or payload type is asserted.
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Key<const N: usize>([u8; N]);

impl<const N: usize> Hash for Key<N> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

#[derive(Default)]
struct Flag {
    _present: bool,
    _words: [u64; 7],
}

#[inline(never)]
fn exercise<const N: usize, V: Default>(map: &mut IndexMap<Key<N>, V>, k: &Key<N>) {
    black_box(map.get(black_box(k)));
    black_box(map.get_index_of(black_box(k)));
    black_box(map.get_full(black_box(k)));
    black_box(map.insert(*k, V::default()));
    black_box(map.get_mut(k));
    black_box(map.entry(*k).or_default());
    black_box(map.contains_key(k));
    black_box(map.swap_remove(k));
    black_box(map.shift_remove(k));
}

fn main() {
    macro_rules! payloads {
        ($n:literal; $($v:ty),*) => {
            $(exercise::<$n, $v>(black_box(&mut IndexMap::new()), black_box(&Key([0; $n])));)*
        };
    }
    payloads!(20; [u64; 3], [u8; 20], [u64; 8], [u64; 10], [u64; 15], [u64; 16], [u64; 28],
              (String, [u64; 12]), Flag);
    payloads!(16; [u64; 8], [u64; 10]);
}
