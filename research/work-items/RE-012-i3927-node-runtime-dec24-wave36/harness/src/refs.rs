//! Other users of two generic parts of the standard library. They only decide how rustc groups the generic code into
//! codegen units: the chained iterator with the collected list, the closure called through a reference elsewhere.
use base::Address;
use std::hint::black_box;

macro_rules! refs { ($($n:literal)*) => { pub fn refs() { $(
    let mut last = [$n as u8; 20];
    let mut f = |k: &Address| {
        let same = last == *k;
        for (a, b) in last.iter_mut().zip(k) { *a = a.rotate_left($n) ^ *b; }
        if same { None } else { Some((*k, last)) }
    };
    let mut g = &mut f;
    black_box::<&mut dyn FnMut(&Address) -> Option<(Address, Address)>>(&mut g);
)* } } }
refs! { 1 2 }

/// Other users of chained iterators.
macro_rules! chains { ($($n:literal)*) => { pub fn chains(a: &[u64], b: &[u64], out: &mut [u64; 30]) { $(
    let mut sum = $n;
    let _ = black_box(a.iter().map(|x| x ^ $n).chain(b.iter().map(|x| x.rotate_left($n))).try_fold(0u64, |t, x| { sum = sum * 3 + x; t.checked_add(x) }));
    out[$n] = sum;
)* } } }
chains! { 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 }
