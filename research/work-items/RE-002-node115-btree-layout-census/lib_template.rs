#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

pub trait Gen: Clone + Ord {
    fn gen(i: usize) -> Self;
}

macro_rules! arr_ty {
    ($name:ident, $elem:ty) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
        pub struct $name<const N: usize, const P: u8 = 0>(pub [$elem; N]);
        impl<const N: usize, const P: u8> Gen for $name<N, P> {
            #[inline]
            fn gen(i: usize) -> Self {
                let mut a = [0 as $elem; N];
                if N > 0 {
                    a[0] = i as $elem;
                }
                Self(a)
            }
        }
    };
}
arr_ty!(A8, u64);
arr_ty!(A4, u32);
arr_ty!(A2, u16);
arr_ty!(A1, u8);

// Heap-owning 24-byte components: #115 maps keyed or valued by String/Vec inline the
// sysroot's String/Vec equality and drop. Profile-tagged newtypes compile to the same code.
macro_rules! heap_ty {
    ($name:ident, $inner:ty, $make:expr) => {
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
        pub struct $name<const P: u8 = 0>(pub $inner);
        impl<const P: u8> Gen for $name<P> {
            #[inline]
            fn gen(i: usize) -> Self {
                Self($make(i))
            }
        }
    };
}
heap_ty!(Str, String, |i: usize| i.to_string());
heap_ty!(VecU64, Vec<u64>, |i: usize| vec![i as u64]);
heap_ty!(Bytes, Vec<u8>, |i: usize| vec![i as u8]);

#[inline(never)]
pub fn map_ops<K: Gen, V: Gen>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i.wrapping_mul(7) % (n + 1)), V::gen(i));
    }
    let mut acc = m.len();
    for i in 0..n {
        if m.contains_key(&K::gen(i)) {
            acc += 1;
        }
        if let Some(v) = m.get_mut(&K::gen(i)) {
            *v = V::gen(i + 1);
        }
        if let Some(v) = m.get(&K::gen(i + 1)) {
            black_box(v);
        }
    }
    for (k, v) in m.iter() {
        black_box((k, v));
    }
    for (k, v) in m.iter().rev() {
        black_box((k, v));
    }
    for k in m.keys() {
        black_box(k);
    }
    for v in m.values() {
        black_box(v);
    }
    for v in m.values_mut() {
        *v = V::gen(3);
    }
    for (_, v) in m.iter_mut() {
        *v = V::gen(4);
    }
    acc += m.range(K::gen(1)..K::gen(n / 2)).count();
    for (_, v) in m.range_mut(K::gen(1)..) {
        *v = V::gen(5);
    }
    *m.entry(K::gen(n + 3)).or_insert(V::gen(1)) = V::gen(2);
    if let Some((k, v)) = m.first_key_value() {
        black_box((k, v));
    }
    if let Some((k, v)) = m.last_key_value() {
        black_box((k, v));
    }
    let mut c = m.clone();
    let mut tail = c.split_off(&K::gen(n / 3));
    c.append(&mut tail);
    c.retain(|_, _| black_box(true));
    for i in 0..n / 2 {
        if let Some(v) = c.remove(&K::gen(i)) {
            black_box(v);
        }
    }
    acc += c.pop_first().is_some() as usize + c.pop_last().is_some() as usize;
    for (k, v) in c.into_iter() {
        black_box((&k, &v));
    }
    let b: BTreeMap<K, V> = (0..n).map(|i| (K::gen(i), V::gen(i))).collect();
    acc += b.len();
    for (k, v) in b {
        black_box((&k, &v));
        acc += 1;
    }
    let mut e: BTreeMap<K, V> = BTreeMap::new();
    e.extend((0..n).map(|i| (K::gen(i), V::gen(i))));
    acc += e.len();
    black_box(&m);
    drop(m);
    drop(e);
    acc
}

#[inline(never)]
pub fn set_ops<K: Gen>(n: usize) -> usize {
    let mut s: BTreeSet<K> = BTreeSet::new();
    for i in 0..n {
        s.insert(K::gen(i.wrapping_mul(7) % (n + 1)));
    }
    let mut acc = s.len();
    for i in 0..n {
        acc += s.contains(&K::gen(i)) as usize;
    }
    for k in s.iter() {
        black_box(k);
    }
    for k in s.iter().rev() {
        black_box(k);
    }
    acc += s.range(K::gen(1)..K::gen(n / 2)).count();
    if let Some(k) = s.first() {
        black_box(k);
    }
    if let Some(k) = s.last() {
        black_box(k);
    }
    let mut c = s.clone();
    let mut tail = c.split_off(&K::gen(n / 3));
    c.append(&mut tail);
    c.retain(|_| black_box(true));
    for i in 0..n / 2 {
        c.remove(&K::gen(i));
    }
    acc += c.pop_first().is_some() as usize + c.pop_last().is_some() as usize;
    for k in c.into_iter() {
        black_box(&k);
    }
    let b: BTreeSet<K> = (0..n).map(K::gen).collect();
    acc += b.len();
    for k in b {
        black_box(&k);
    }
    black_box(&s);
    drop(s);
    acc
}


use std::collections::{btree_map, btree_set};

impl Gen for () { #[inline] fn gen(_: usize) -> Self {} }
macro_rules! prim_gen { ($($t:ty),*) => { $(impl Gen for $t { #[inline] fn gen(i: usize) -> Self { i as $t } })* } }
prim_gen!(u8, u16, u32, u64, u128);

/// Function pointers force each public BTreeMap method out of line, as many call sites do in #115.
#[inline(never)]
pub fn pin_map<K: Gen + 'static, V: Gen + 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::get::<K> as for<'a> fn(&'a BTreeMap<K, V>, &K) -> Option<&'a V>);
    black_box(BTreeMap::<K, V>::get_mut::<K> as for<'a> fn(&'a mut BTreeMap<K, V>, &K) -> Option<&'a mut V>);
    black_box(BTreeMap::<K, V>::get_key_value::<K> as for<'a> fn(&'a BTreeMap<K, V>, &K) -> Option<(&'a K, &'a V)>);
    black_box(BTreeMap::<K, V>::contains_key::<K> as fn(&BTreeMap<K, V>, &K) -> bool);
    black_box(BTreeMap::<K, V>::entry as for<'a> fn(&'a mut BTreeMap<K, V>, K) -> btree_map::Entry<'a, K, V>);
    black_box(btree_map::Entry::<'static, K, V>::or_insert as fn(btree_map::Entry<'static, K, V>, V) -> &'static mut V);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove as fn(btree_map::OccupiedEntry<'static, K, V>) -> V);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::first_key_value as for<'a> fn(&'a BTreeMap<K, V>) -> Option<(&'a K, &'a V)>);
    black_box(BTreeMap::<K, V>::last_key_value as for<'a> fn(&'a BTreeMap<K, V>) -> Option<(&'a K, &'a V)>);
    black_box(BTreeMap::<K, V>::split_off::<K> as fn(&mut BTreeMap<K, V>, &K) -> BTreeMap<K, V>);
    black_box(BTreeMap::<K, V>::append as fn(&mut BTreeMap<K, V>, &mut BTreeMap<K, V>));
    black_box(BTreeMap::<K, V>::clear as fn(&mut BTreeMap<K, V>));
    black_box(BTreeMap::<K, V>::range::<K, std::ops::Range<K>> as for<'a> fn(&'a BTreeMap<K, V>, std::ops::Range<K>) -> btree_map::Range<'a, K, V>);
    black_box(BTreeMap::<K, V>::range::<K, std::ops::RangeFrom<K>> as for<'a> fn(&'a BTreeMap<K, V>, std::ops::RangeFrom<K>) -> btree_map::Range<'a, K, V>);
    black_box(BTreeMap::<K, V>::range_mut::<K, std::ops::RangeFrom<K>> as for<'a> fn(&'a mut BTreeMap<K, V>, std::ops::RangeFrom<K>) -> btree_map::RangeMut<'a, K, V>);
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
    black_box(core::mem::drop::<BTreeMap<K, V>> as fn(BTreeMap<K, V>));
    black_box(core::mem::drop::<btree_map::IntoIter<K, V>> as fn(btree_map::IntoIter<K, V>));
    black_box(<BTreeMap<K, V> as IntoIterator>::into_iter as fn(BTreeMap<K, V>) -> btree_map::IntoIter<K, V>);
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<Vec<(K, V)>> as fn(Vec<(K, V)>) -> BTreeMap<K, V>);
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::Iter<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::IterMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::IterMut<'static, K, V>) -> Option<(&'static K, &'static mut V)>);
    black_box(<btree_map::Keys<'static, K, V> as Iterator>::next as fn(&mut btree_map::Keys<'static, K, V>) -> Option<&'static K>);
    black_box(<btree_map::Values<'static, K, V> as Iterator>::next as fn(&mut btree_map::Values<'static, K, V>) -> Option<&'static V>);
    black_box(<btree_map::ValuesMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::ValuesMut<'static, K, V>) -> Option<&'static mut V>);
    black_box(<btree_map::Range<'static, K, V> as Iterator>::next as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::Range<'static, K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::Range<'static, K, V>) -> Option<(&'static K, &'static V)>);
    black_box(<btree_map::RangeMut<'static, K, V> as Iterator>::next as fn(&mut btree_map::RangeMut<'static, K, V>) -> Option<(&'static K, &'static mut V)>);
    black_box(<btree_map::IntoKeys<K, V> as Iterator>::next as fn(&mut btree_map::IntoKeys<K, V>) -> Option<K>);
    black_box(<btree_map::IntoValues<K, V> as Iterator>::next as fn(&mut btree_map::IntoValues<K, V>) -> Option<V>);
}

#[inline(never)]
pub fn pin_set<K: Gen + 'static>() {
    black_box(BTreeSet::<K>::insert as fn(&mut BTreeSet<K>, K) -> bool);
    black_box(BTreeSet::<K>::remove::<K> as fn(&mut BTreeSet<K>, &K) -> bool);
    black_box(BTreeSet::<K>::contains::<K> as fn(&BTreeSet<K>, &K) -> bool);
    black_box(BTreeSet::<K>::pop_first as fn(&mut BTreeSet<K>) -> Option<K>);
    black_box(BTreeSet::<K>::pop_last as fn(&mut BTreeSet<K>) -> Option<K>);
    black_box(BTreeSet::<K>::split_off::<K> as fn(&mut BTreeSet<K>, &K) -> BTreeSet<K>);
    black_box(BTreeSet::<K>::append as fn(&mut BTreeSet<K>, &mut BTreeSet<K>));
    black_box(<BTreeSet<K> as Clone>::clone as fn(&BTreeSet<K>) -> BTreeSet<K>);
    black_box(core::mem::drop::<BTreeSet<K>> as fn(BTreeSet<K>));
    black_box(<BTreeSet<K> as FromIterator<K>>::from_iter::<Vec<K>> as fn(Vec<K>) -> BTreeSet<K>);
    black_box(<btree_set::IntoIter<K> as Iterator>::next as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
    black_box(<btree_set::Iter<'static, K> as Iterator>::next as fn(&mut btree_set::Iter<'static, K>) -> Option<&'static K>);
    black_box(<btree_set::Iter<'static, K> as DoubleEndedIterator>::next_back as fn(&mut btree_set::Iter<'static, K>) -> Option<&'static K>);
    black_box(<btree_set::Range<'static, K> as Iterator>::next as fn(&mut btree_set::Range<'static, K>) -> Option<&'static K>);
}


/// Function pointers keep each VecDeque method out of line, as its many call sites in #115 do.
#[inline(never)]
pub fn pin_deque<T: Gen + Copy + 'static>() {
    use std::collections::{vec_deque, VecDeque};
    black_box(VecDeque::<T>::push_back as fn(&mut VecDeque<T>, T));
    black_box(VecDeque::<T>::push_front as fn(&mut VecDeque<T>, T));
    black_box(VecDeque::<T>::pop_back as fn(&mut VecDeque<T>) -> Option<T>);
    black_box(VecDeque::<T>::pop_front as fn(&mut VecDeque<T>) -> Option<T>);
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::remove as fn(&mut VecDeque<T>, usize) -> Option<T>);
    black_box(VecDeque::<T>::reserve as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::reserve_exact as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::with_capacity as fn(usize) -> VecDeque<T>);
    black_box(VecDeque::<T>::truncate as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::clear as fn(&mut VecDeque<T>));
    black_box(VecDeque::<T>::shrink_to_fit as fn(&mut VecDeque<T>));
    black_box(VecDeque::<T>::make_contiguous as for<'a> fn(&'a mut VecDeque<T>) -> &'a mut [T]);
    black_box(VecDeque::<T>::rotate_left as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::rotate_right as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::split_off as fn(&mut VecDeque<T>, usize) -> VecDeque<T>);
    black_box(VecDeque::<T>::append as fn(&mut VecDeque<T>, &mut VecDeque<T>));
    black_box(VecDeque::<T>::swap_remove_back as fn(&mut VecDeque<T>, usize) -> Option<T>);
    black_box(VecDeque::<T>::swap_remove_front as fn(&mut VecDeque<T>, usize) -> Option<T>);
    black_box(VecDeque::<T>::drain::<std::ops::RangeFull> as for<'a> fn(&'a mut VecDeque<T>, std::ops::RangeFull) -> vec_deque::Drain<'a, T>);
    black_box(VecDeque::<T>::drain::<std::ops::Range<usize>> as for<'a> fn(&'a mut VecDeque<T>, std::ops::Range<usize>) -> vec_deque::Drain<'a, T>);
    black_box(core::mem::drop::<vec_deque::Drain<'static, T>> as fn(vec_deque::Drain<'static, T>));
    black_box(core::mem::drop::<VecDeque<T>> as fn(VecDeque<T>));
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    black_box(<VecDeque<T> as From<Vec<T>>>::from as fn(Vec<T>) -> VecDeque<T>);
    black_box(<Vec<T> as From<VecDeque<T>>>::from as fn(VecDeque<T>) -> Vec<T>);
    black_box(<VecDeque<T> as FromIterator<T>>::from_iter::<Vec<T>> as fn(Vec<T>) -> VecDeque<T>);
    black_box(<VecDeque<T> as Extend<T>>::extend::<Vec<T>> as fn(&mut VecDeque<T>, Vec<T>));
    black_box(<VecDeque<T> as Extend<&'static T>>::extend::<&'static [T]> as fn(&mut VecDeque<T>, &'static [T]));
    black_box(<vec_deque::IntoIter<T> as Iterator>::next as fn(&mut vec_deque::IntoIter<T>) -> Option<T>);
    black_box(<vec_deque::Iter<'static, T> as Iterator>::next as fn(&mut vec_deque::Iter<'static, T>) -> Option<&'static T>);
    black_box(<vec_deque::Iter<'static, T> as DoubleEndedIterator>::next_back as fn(&mut vec_deque::Iter<'static, T>) -> Option<&'static T>);
    black_box(<vec_deque::IterMut<'static, T> as Iterator>::next as fn(&mut vec_deque::IterMut<'static, T>) -> Option<&'static mut T>);
    black_box(<vec_deque::Drain<'static, T> as Iterator>::next as fn(&mut vec_deque::Drain<'static, T>) -> Option<T>);
}


// Usage profiles. LLVM inlines a BTree helper into its only caller, so which helpers stay
// out of line depends on which operations a map type uses. #115 types use subsets
// (collect-only, insert-only, ...); each profile gets its own tagged types (A8<N, P>).

/// P = 1: built by collect, iterated, dropped.
#[inline(never)]
pub fn prof_collect<K: Gen, V: Gen>(n: usize) -> usize {
    let m: BTreeMap<K, V> = (0..n).map(|i| (K::gen(i), V::gen(i))).collect();
    let mut acc = 0;
    for (k, v) in m.iter() {
        black_box((k, v));
        acc += 1;
    }
    black_box(&m);
    drop(m);
    acc
}

/// P = 2: insert, lookups, iteration, drop; nothing removed.
#[inline(never)]
pub fn prof_insert<K: Gen, V: Gen>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i.wrapping_mul(7) % (n + 1)), V::gen(i));
    }
    let mut acc = 0;
    if let Some(v) = m.get(&K::gen(n / 2)) {
        black_box(v);
    }
    for (k, v) in m.iter() {
        black_box((k, v));
        acc += 1;
    }
    black_box(&m);
    drop(m);
    acc
}

/// P = 3: insert and remove.
#[inline(never)]
pub fn prof_remove<K: Gen, V: Gen>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i.wrapping_mul(7) % (n + 1)), V::gen(i));
    }
    let mut acc = 0;
    for i in 0..n / 2 {
        if let Some(v) = m.remove(&K::gen(i)) {
            black_box(v);
            acc += 1;
        }
    }
    black_box(&m);
    drop(m);
    acc
}

/// P = 4: collected, then consumed by value.
#[inline(never)]
pub fn prof_consume<K: Gen, V: Gen>(n: usize) -> usize {
    let m: BTreeMap<K, V> = (0..n).map(|i| (K::gen(i), V::gen(i))).collect();
    let mut acc = 0;
    for (k, v) in m {
        black_box((&k, &v));
        acc += 1;
    }
    acc
}

/// P = 5: insert, clone, drop.
#[inline(never)]
pub fn prof_clone<K: Gen, V: Gen>(n: usize) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(K::gen(i), V::gen(i));
    }
    let c = black_box(m.clone());
    let acc = c.len();
    drop(c);
    drop(m);
    acc
}

/// P = 6: set built by insert, queried, iterated, dropped.
#[inline(never)]
pub fn prof_set_insert<K: Gen>(n: usize) -> usize {
    let mut s: BTreeSet<K> = BTreeSet::new();
    for i in 0..n {
        s.insert(K::gen(i.wrapping_mul(7) % (n + 1)));
    }
    let mut acc = s.contains(&K::gen(n / 2)) as usize;
    for k in s.iter() {
        black_box(k);
        acc += 1;
    }
    drop(s);
    acc
}

/// P = 7: set collected, iterated, dropped.
#[inline(never)]
pub fn prof_set_collect<K: Gen>(n: usize) -> usize {
    let s: BTreeSet<K> = (0..n).map(K::gen).collect();
    let mut acc = 0;
    for k in s.iter() {
        black_box(k);
        acc += 1;
    }
    drop(s);
    acc
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
// CALLS
    acc
}

#[inline(never)]
pub fn deque_ops<T: Gen + Copy>(n: usize) -> usize {
    use std::collections::VecDeque;
    let mut d: VecDeque<T> = VecDeque::new();
    for i in 0..n {
        if i & 1 == 0 {
            d.push_back(T::gen(i));
        } else {
            d.push_front(T::gen(i));
        }
    }
    let mut acc = d.len();
    if n > 2 {
        d.insert(n / 2, T::gen(9));
        if let Some(x) = d.remove(1) {
            black_box(&x);
        }
        d.rotate_left(1);
        d.rotate_right(1);
        d.swap(0, 1);
    }
    for x in d.iter() {
        black_box(x);
    }
    for x in d.iter_mut() {
        *x = T::gen(1);
    }
    d.make_contiguous();
    d.retain(|_| black_box(true));
    let mut e = d.clone();
    e.extend(d.iter().copied());
    acc += e.drain(..e.len() / 2).count();
    e.truncate(n / 3);
    e.shrink_to_fit();
    while let Some(x) = d.pop_front() {
        black_box(&x);
        if let Some(y) = d.pop_back() {
            black_box(&y);
        }
    }
    let f: VecDeque<T> = (0..n).map(T::gen).collect();
    acc += f.len();
    for x in f {
        black_box(&x);
    }
    acc + e.len()
}
