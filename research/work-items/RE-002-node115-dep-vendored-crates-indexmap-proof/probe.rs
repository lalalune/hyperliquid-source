use indexmap::{map::Entry, IndexMap};
use std::hash::{Hash, Hasher};
#[derive(Eq, PartialEq, Clone, Copy)]
pub struct Key<const N: usize>([u8; N]);
impl<const N: usize> Hash for Key<N> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
#[no_mangle]
pub fn lookup<'a>(m: &'a IndexMap<Id, u64>, k: &Id) -> Option<&'a u64> {
    m.get(k)
}
#[no_mangle]
pub fn reduce(m: &mut IndexMap<Key<20>, u64>, k: Key<20>, n: u64) {
    if let Entry::Occupied(mut e) = m.entry(k) {
        match e.get().checked_sub(n) {
            Some(0) => {
                e.swap_remove();
            }
            Some(v) => *e.get_mut() = v,
            None => {}
        }
    }
}
fn main() {
    std::hint::black_box(lookup);
    std::hint::black_box(reduce);
    black_box(f16 as fn(&mut _, _));
    black_box(other as fn(&mut _, _));
    load::<Id>();
    load::<Key<20>>();
    load::<u64>();
    load::<u32>();
}
use std::hint::black_box;
fn load<K: Copy + Hash + Eq>() {
    black_box(sample::<K, [u64; 2]> as fn(&mut IndexMap<K, [u64; 2]>, K));
    black_box(sample::<K, [u64; 3]> as fn(&mut IndexMap<K, [u64; 3]>, K));
    black_box(sample::<K, [u64; 4]> as fn(&mut IndexMap<K, [u64; 4]>, K));
    black_box(sample::<K, [u64; 5]> as fn(&mut IndexMap<K, [u64; 5]>, K));
    black_box(sample::<K, [u64; 6]> as fn(&mut IndexMap<K, [u64; 6]>, K));
}
fn sample<K: Copy + Hash + Eq, V: Default>(m: &mut IndexMap<K, V>, k: K) {
    black_box(m.get(&k));
    black_box(m.entry(k).or_default());
    black_box(m.insert(k, V::default()));
    black_box(m.swap_remove(&k));
}
fn other(m: &mut IndexMap<Key<20>, u64>, k: Key<20>) {
    black_box(m.get(&k));
    black_box(m.insert(k, 1));
    black_box(m.swap_remove(&k));
}
#[repr(align(8))]
#[derive(Eq, PartialEq, Copy, Clone)]
pub struct Id([u8; 16]);
impl Hash for Id {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
fn f16(m: &mut IndexMap<Id, u64>, k: Id) {
    black_box(m.entry(k).or_default());
    black_box(m.get_mut(&k));
    black_box(m.insert(k, 1));
    black_box(m.swap_remove(&k));
}

#[test]
fn boundary_cases() {
    let a = Key([1; 20]);
    let b = Key([2; 20]);
    let c = Key([3; 20]);
    let mut m = IndexMap::from([(a, 0), (b, 1), (c, u64::MAX)]);
    reduce(&mut m, Key([4; 20]), 0);
    reduce(&mut m, b, u64::MAX);
    reduce(&mut m, c, 0);
    assert_eq!(m.values().copied().collect::<Vec<_>>(), [0, 1, u64::MAX]);
    reduce(&mut m, c, 1);
    assert_eq!(m[&c], u64::MAX - 1);
    reduce(&mut m, a, 0);
    assert!(m.keys().copied().eq([c, b]));
    reduce(&mut m, b, 1);
    assert!(m.keys().copied().eq([c]));
}
