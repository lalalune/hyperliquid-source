use crate::*;
use std::collections::BTreeMap;
#[repr(C)]
pub struct L1Map<K, V>(pub [u64; 4], std::marker::PhantomData<(K, V)>);
/// Stand-in weight: enough opaque calls that the generic bodies stay out of line without `inline(never)`
/// (which would make rustc share them across crates).
#[inline(always)]
fn weight<T>(x: &T) {
    macro_rules! w { ($($n:literal)*) => { $( if black_box($n) == 0 { panic!() } black_box((x, $n)); )* } }
    w!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
}
pub enum Entry<'a, K, V> {
    Vacant { slot: Option<&'a mut BTreeMap<K, V>>, a: usize, b: usize, key: K },
    Occupied { v: Option<&'a mut V>, a: usize, b: usize },
}
impl<K: Copy + Ord, V: Default> L1Map<K, V> {
    pub fn entry(&mut self, mut key: K) -> Entry<'_, K, V> {
        boundary();
        weight(&self.0);
        black_box((&mut self.0, &mut key));
        black_box(Entry::Vacant { slot: None, a: 0, b: 0, key })
    }
}
impl<K: Copy + Ord, V: Default> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        boundary();
        weight(&self.0);
        black_box(key as *const K as usize);
        black_box(None)
    }
    pub fn row(&mut self, key: &K) -> &mut V {
        boundary();
        weight(&self.0);
        black_box(key as *const K as usize);
        self.entry(*key).or_default()
    }
}
impl<'a, K: Copy + Ord, V: Default> Entry<'a, K, V> {
    pub fn or_default(mut self) -> &'a mut V {
        boundary();
        black_box(&mut self);
        weight(&0);
        match self {
            Entry::Occupied { v: Some(v), .. } => v,
            Entry::Vacant { slot: Some(m), key, .. } => m.entry(key).or_default(),
            _ => panic!(),
        }
    }
}
