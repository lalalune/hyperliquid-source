use lk::*;

macro_rules! ent {
    ($n:ident, $k:ty, $v:ty) => {
        #[inline(never)]
        pub fn $n(m: &mut M<$k, $v>, k: $k, f: impl FnOnce() -> $v) -> usize {
            m.entry(k).or_insert_with(f);
            m.len()
        }
    };
}

ent!(e1, (S, u32), [u64; 3]);
ent!(e2, ((S, u32), u8), [u64; 2]);
ent!(e3, String, Timing);
ent!(e4, KA, String);
ent!(e5, (S, u32), V5);
ent!(e6, ((S, u32), u8), [u64; 7]);
ent!(e7, (S, u32), V4);

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let s: S = Box::leak(a[0].clone().into_boxed_str());
    let mut m1 = M::default();
    a1(&mut m1, (s, 1), [1; 3]);
    e1(&mut m1, (s, 2), || [2; 3]);
    let mut m2 = M::default();
    a2(&mut m2, ((s, 1), 2), [1; 2]);
    e2(&mut m2, ((s, 1), 3), || [2; 2]);
    let mut m3 = M::default();
    a3(&mut m3, a[0].clone(), Timing { v: a[0].clone().into_bytes(), rest: [0; 73] });
    e3(&mut m3, a[0].clone(), || Timing { v: vec![], rest: [1; 73] });
    let mut m4 = M::default();
    a4(&mut m4, KA { id: 1, loc: (s, 1) }, a[0].clone());
    e4(&mut m4, KA { id: 2, loc: (s, 2) }, || a[0].clone());
    let mut m5 = M::default();
    a5(&mut m5, (s, 1), V5 { s: a[0].clone(), r: [0; 5] });
    e5(&mut m5, (s, 2), || V5 { s: a[0].clone(), r: [1; 5] });
    let mut m6 = M::default();
    a6(&mut m6, ((s, 1), 2), [1; 7]);
    e6(&mut m6, ((s, 1), 3), || [2; 7]);
    let mut m7 = M::default();
    a7(&mut m7, (s, 1), V4 { s: a[0].clone(), r: [0; 4] });
    e7(&mut m7, (s, 2), || V4 { s: a[0].clone(), r: [1; 4] });
    println!("{} {} {} {} {} {} {}", m1.len(), m2.len(), m3.len(), m4.len(), m5.len(), m6.len(), m7.len());
    support::touch();
}
