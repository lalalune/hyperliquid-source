use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key([u8; 20]);

impl Hash for Key {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

#[inline(never)]
fn exercise<V: Default>(m: &mut IndexMap<Key, V>, key: &Key) {
    black_box(m.get(black_box(key)));
    black_box(m.get_mut(black_box(key)));
    black_box(m.get_index_of(black_box(key)));
    black_box(m.get_full(key));
    black_box(m.contains_key(key));
    black_box(m.insert(*key, V::default()));
    black_box(m.swap_remove(key));
    black_box(m.shift_remove(key));
}

fn main() {
    let k = black_box(Key([0; 20]));
    exercise(black_box(&mut IndexMap::<_, ()>::new()), &k);
    exercise(black_box(&mut IndexMap::<_, Vec<u8>>::new()), &k);
    exercise(black_box(&mut IndexMap::<_, [u64; 8]>::new()), &k);
}
