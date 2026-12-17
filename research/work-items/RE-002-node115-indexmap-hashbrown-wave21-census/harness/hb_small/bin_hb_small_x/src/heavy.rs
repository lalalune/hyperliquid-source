//! Filler instantiations of std `Vec<T>` and hashbrown `HashMap` methods over harness word
//! types (keeps the `alloc::vec` and `hashbrown::raw` codegen units large). Independently
//! authored; no target bytes.
#![allow(dead_code)]

use core::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct H<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for H<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

#[inline(never)]
fn hv<T: Clone + Default + PartialEq + Eq + core::hash::Hash>(n: usize) {
    let mut v: Vec<T> = vec![T::default(); n];
    v.retain(|x| black_box(x) == &T::default());
    v.dedup();
    v.extend_from_slice(&[T::default(), T::default()]);
    v.insert(0, T::default());
    black_box(v.remove(0));
    v.truncate(n / 2);
    let mut w = Vec::new();
    w.clone_from(&v);
    black_box(&w);
    let mut m: hashbrown::HashMap<T, u64> = hashbrown::HashMap::new();
    for x in v.iter() {
        m.insert(x.clone(), 1);
    }
    black_box(m.remove(&T::default()));
    m.retain(|_, v| black_box(*v) > 0);
    black_box(m.len());
}

macro_rules! hvs { ($n:expr; $($w:literal)*) => { $( hv::<H<$w>>($n); )* }; }

pub fn run_all(buf: &[u8]) {
    let n = buf.len();
    hvs!(n; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
}
