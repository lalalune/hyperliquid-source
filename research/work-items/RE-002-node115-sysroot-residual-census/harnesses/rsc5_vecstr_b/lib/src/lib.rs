#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::VecDeque;
use std::hint::black_box;

pub mod ctx {
use std::cmp::Reverse;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[cold]
#[inline(never)]
pub fn coldmark() {
    black_box(());
}

#[inline(never)]
pub fn coldbr<T: Clone>(a: &T, n: usize) -> Option<T> {
    if n == 7 {
        coldmark();
        Some(a.clone())
    } else {
        None
    }
}

pub type Rq<K, V> = Reverse<Result<VecDeque<(K, V)>, BTreeMap<K, V>>>;
pub type Rr<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

pub fn rq<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rq<K, V> = Reverse(Ok(black_box(VecDeque::new())));
    let x = coldbr(&r, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

pub fn rqv<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rq<K, V> = Reverse(Ok(black_box(VecDeque::new())));
    let v: Vec<Rq<K, V>> = black_box(vec![r]);
    let x = coldbr(&v, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

pub fn rr<K: Clone + Ord, V: Clone>(n: usize) -> usize {
    let r: Rr<K, V> = Ok(black_box(VecDeque::new()));
    let x = coldbr(&r, n);
    let k = x.is_some() as usize;
    black_box(x);
    k
}

}
use ctx::*;
#[inline(never)]
pub fn ext_dq<T: Clone>(a: &mut VecDeque<T>, b: &VecDeque<T>) {
    a.extend(b.iter().cloned());
}

#[inline(never)]
pub fn ext_sl<T: Clone>(a: &mut VecDeque<T>, b: &[T]) {
    a.extend(b.iter().cloned());
}

pub fn pin<T: Clone + 'static>() {
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}

#[inline(never)]
pub fn mw<T: Copy>(v: &[T], f: fn(&T) -> u64) -> u64 {
    v.iter().map(f).fold(0u64, u64::wrapping_add)
}

fn sq<T: Copy + Into<u64>>(x: &T) -> u64 {
    (*x).into()
}

pub mod bw {
    use std::collections::BTreeMap;
    use std::hint::black_box;
    #[inline(never)]
    pub fn bc<K: Clone + Ord, V: Clone>(m: &BTreeMap<K, V>) -> usize {
        let c = m.clone();
        let n = c.len();
        black_box(c);
        n
    }
}

pub mod bm {
    use super::ctx::Rq;
    #[cold]
    #[inline(never)]
    fn coldmark() {
        black_box(());
    }
    use std::cmp::Reverse;
    use std::collections::{BTreeMap, VecDeque};
    use std::hint::black_box;
    pub trait ColdClone {
        fn cold_clone<T: Clone>(&self, a: &T, n: usize) -> Option<T>;
    }
    impl<K, V> ColdClone for BTreeMap<K, V> {
        #[inline(never)]
        fn cold_clone<T: Clone>(&self, a: &T, n: usize) -> Option<T> {
            if n == 7 {
                black_box(self);
                coldmark();
                Some(a.clone())
            } else {
                None
            }
        }
    }
    pub fn brq<K: Clone + Ord, V: Clone>(n: usize) -> usize {
        let m: BTreeMap<K, V> = black_box(BTreeMap::new());
        let r: Rq<K, V> = Reverse(Ok(black_box(VecDeque::new())));
        let x = m.cold_clone(&r, n);
        let k = x.is_some() as usize;
        black_box(x);
        k
    }
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0;
    acc += bm::brq::<String, Option<String>>(n);
    acc += bm::brq::<String, String>(n);
    acc += bw::bc::<u8, u64>(&black_box(Default::default()));
    acc += bw::bc::<u16, u64>(&black_box(Default::default()));
    acc += bw::bc::<u32, u64>(&black_box(Default::default()));
    acc += bw::bc::<u64, u64>(&black_box(Default::default()));
    acc += bw::bc::<i64, u64>(&black_box(Default::default()));
    acc += bw::bc::<u64, u32>(&black_box(Default::default()));
    acc += mw::<u8>(black_box(&[][..]), sq::<u8>) as usize;
    acc += mw::<u16>(black_box(&[][..]), sq::<u16>) as usize;
    acc += mw::<u32>(black_box(&[][..]), sq::<u32>) as usize;
    acc += mw::<u64>(black_box(&[][..]), sq::<u64>) as usize;
    acc += mw::<bool>(black_box(&[][..]), sq::<bool>) as usize;
    acc += mw::<char>(black_box(&[][..]), sq::<char>) as usize;
    pin::<(String, Option<String>)>();
    pin::<(Vec<u8>, Option<String>)>();
    pin::<(String, Option<Vec<u8>>)>();
    pin::<(Vec<u8>, Option<Vec<u8>>)>();
    pin::<(String, String)>();
    // a: clone-only
    acc += rq::<String, Option<String>>(n);
    // b: clone + extend from VecDeque
    acc += rq::<Vec<u8>, Option<String>>(n);
    let mut d1: VecDeque<(Vec<u8>, Option<String>)> = black_box(VecDeque::new());
    ext_dq(&mut d1, &black_box(VecDeque::new()));
    black_box(&d1);
    // c: clone + extend from slice
    acc += rq::<String, Option<Vec<u8>>>(n);
    let mut d2: VecDeque<(String, Option<Vec<u8>>)> = black_box(VecDeque::new());
    ext_sl(&mut d2, black_box(&[][..]));
    black_box(&d2);
    // d: two outer clones sharing the inner types
    acc += rq::<Vec<u8>, Option<Vec<u8>>>(n);
    acc += rr::<Vec<u8>, Option<Vec<u8>>>(n);
    // e: (String, String) clone-only
    acc += rq::<String, String>(n);
    // f: Vec<Rq<String, String>> clone-only
    acc += rqv::<String, String>(n);
    acc
}
