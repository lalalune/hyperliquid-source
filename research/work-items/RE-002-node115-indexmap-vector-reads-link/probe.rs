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
    macro_rules! probe {
        ($key:expr; $($payload:ty),*) => {
            $(exercise(black_box(&mut IndexMap::<_, $payload>::new()), black_box(&$key));)*
        };
    }
    probe!(42u64;u64,[u64;1],[u64;2],[u64;4],(String,[u64;1]),(Vec<u64>,[u64;1]),(bool,[u64;3]),[u64;13]);
    probe!(42u32;[u64;7]);
    probe!(Key([0;20]); (), Vec<u8>, [u64;3], [u64;8], [u64;4], [u64;1], u32, [u8;24], [u64;2]);
    probe!(Key([0;16]);[u64;8]);
}
