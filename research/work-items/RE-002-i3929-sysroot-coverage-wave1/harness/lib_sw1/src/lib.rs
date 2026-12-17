#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables, unused_imports)]
use core::cmp::Ordering;
use core::fmt::{self, Debug};
use core::hint::black_box;
use std::collections::{BTreeMap, BTreeSet, LinkedList, VecDeque};
use std::io::{BufWriter, Cursor, Write};

#[repr(C, align(1))] #[derive(Clone, Copy)] pub struct A1<const N: usize>(pub [u8; N]);
#[repr(C, align(2))] #[derive(Clone, Copy)] pub struct A2<const N: usize>(pub [u16; N]);
#[repr(C, align(4))] #[derive(Clone, Copy)] pub struct A4<const N: usize>(pub [u32; N]);
#[repr(C, align(8))] #[derive(Clone, Copy)] pub struct A8<const N: usize>(pub [u64; N]);
#[repr(C, align(16))] #[derive(Clone, Copy)] pub struct A16<const N: usize>(pub [u128; N]);
#[repr(C, align(8))] #[derive(Clone)] pub struct D8<const N: usize>(pub Vec<u8>, pub [u64; N]);

impl<const N: usize> Default for A1<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Default for A2<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Default for A4<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Default for A8<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Default for A16<N> { fn default() -> Self { Self([0; N]) } }
impl<const N: usize> Default for D8<N> { fn default() -> Self { Self(Vec::new(), [0; N]) } }

macro_rules! impl_ord_dbg {
    ($ty:ident, $f:tt) => {
        impl<const N: usize> PartialEq for $ty<N> {
            fn eq(&self, o: &Self) -> bool { self.$f == o.$f }
        }
        impl<const N: usize> Eq for $ty<N> {}
        impl<const N: usize> PartialOrd for $ty<N> {
            fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) }
        }
        impl<const N: usize> Ord for $ty<N> {
            fn cmp(&self, o: &Self) -> Ordering { self.$f.cmp(&o.$f) }
        }
        impl<const N: usize> Debug for $ty<N> {
            #[inline(never)]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("x") }
        }
    };
}
impl_ord_dbg!(A1, 0);
impl_ord_dbg!(A2, 0);
impl_ord_dbg!(A4, 0);
impl_ord_dbg!(A8, 0);
impl_ord_dbg!(A16, 0);
impl_ord_dbg!(D8, 1);

#[inline(never)]
fn ex_vd_ll_sl<T: Clone + PartialEq + Debug + Default>() {
    let mut d: VecDeque<T> = black_box(VecDeque::new());
    d.push_back(black_box(T::default()));
    d.push_front(black_box(T::default()));
    black_box(d.pop_front());
    black_box(d.pop_back());
    d.reserve(black_box(32));
    d.shrink_to(black_box(4));
    d.shrink_to_fit();
    let mut sum = 0usize;
    for x in d.iter() { sum = sum.wrapping_add(x as *const T as usize); }
    black_box(sum);
    let d2 = d.clone();
    black_box((d, d2));

    let mut l: LinkedList<T> = black_box(LinkedList::new());
    l.push_back(black_box(T::default()));
    l.push_front(black_box(T::default()));
    black_box((l.pop_front(), l.pop_back(), l));

    let v1: Vec<T> = black_box(Vec::new());
    let v2: Vec<T> = black_box(Vec::new());
    black_box(v1 == v2);
    let mut out = String::new();
    let _ = fmt::write(&mut out, format_args!("{:?}", &v1[..]));
    black_box(out);
}

#[inline(never)]
fn ex_btreeset_diff<K: Ord + Clone + Debug + Default>() {
    let mut a: BTreeSet<K> = black_box(BTreeSet::new());
    let mut b: BTreeSet<K> = black_box(BTreeSet::new());
    a.insert(black_box(K::default()));
    b.insert(black_box(K::default()));
    let c1: Vec<&K> = a.difference(&b).collect();
    let c2: Vec<&K> = a.intersection(&b).collect();
    let c3: Vec<&K> = a.union(&b).collect();
    let c4: Vec<&K> = a.symmetric_difference(&b).collect();
    black_box((c1, c2, c3, c4));
    black_box((a, b));
}

#[inline(never)]
fn ex_btreemap_dbg<K: Ord + Debug + Default, V: Debug + Default>() {
    let m: BTreeMap<K, V> = black_box(BTreeMap::new());
    let mut out = String::new();
    let _ = fmt::write(&mut out, format_args!("{:?}", &m));
    black_box((out, m));
}

#[inline(never)]
fn ex_bt_from_iter<K: Ord + Clone + Default, V: Clone + Default>() {
    let v: Vec<(K, V)> = black_box(Vec::new());
    let m: BTreeMap<K, V> = v.into_iter().collect();
    black_box(m);
}

#[inline(never)]
fn ex_write_fmt_assert<T: Debug + PartialEq + Default>() {
    let mut bw: BufWriter<Vec<u8>> = black_box(BufWriter::new(Vec::new()));
    let _ = write!(&mut bw, "{:?}", black_box(T::default()));
    let mut cur: Cursor<Vec<u8>> = black_box(Cursor::new(Vec::new()));
    let _ = write!(&mut cur, "{:?}", black_box(T::default()));
    let mut v: Vec<u8> = black_box(Vec::new());
    let _ = write!(&mut v, "{:?}", black_box(T::default()));
    let a = black_box(T::default());
    let b = black_box(T::default());
    if black_box(false) {
        assert_eq!(a, b);
    }
    black_box((bw, cur, v));
}

pub fn run_all() {

    if black_box(false) { ex_vd_ll_sl::<bool>(); }
    if black_box(false) { ex_vd_ll_sl::<u8>(); }
    if black_box(false) { ex_vd_ll_sl::<u16>(); }
    if black_box(false) { ex_vd_ll_sl::<u32>(); }
    if black_box(false) { ex_vd_ll_sl::<u64>(); }
    if black_box(false) { ex_vd_ll_sl::<usize>(); }
    if black_box(false) { ex_vd_ll_sl::<u128>(); }
    if black_box(false) { ex_vd_ll_sl::<i32>(); }
    if black_box(false) { ex_vd_ll_sl::<i64>(); }
    if black_box(false) { ex_vd_ll_sl::<i128>(); }
    if black_box(false) { ex_vd_ll_sl::<String>(); }
    if black_box(false) { ex_vd_ll_sl::<Vec<u8>>(); }
    if black_box(false) { ex_vd_ll_sl::<Vec<u64>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<3>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<5>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<6>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<7>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<9>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<12>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<16>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<20>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<24>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<32>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<40>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<48>>(); }
    if black_box(false) { ex_vd_ll_sl::<A1<64>>(); }
    if black_box(false) { ex_vd_ll_sl::<A2<2>>(); }
    if black_box(false) { ex_vd_ll_sl::<A2<3>>(); }
    if black_box(false) { ex_vd_ll_sl::<A2<4>>(); }
    if black_box(false) { ex_vd_ll_sl::<A2<6>>(); }
    if black_box(false) { ex_vd_ll_sl::<A2<8>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<2>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<3>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<4>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<5>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<6>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<8>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<10>>(); }
    if black_box(false) { ex_vd_ll_sl::<A4<12>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<2>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<3>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<4>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<5>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<6>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<7>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<8>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<9>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<10>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<12>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<14>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<16>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<20>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<24>>(); }
    if black_box(false) { ex_vd_ll_sl::<A8<32>>(); }
    if black_box(false) { ex_vd_ll_sl::<A16<2>>(); }
    if black_box(false) { ex_vd_ll_sl::<A16<3>>(); }
    if black_box(false) { ex_vd_ll_sl::<A16<4>>(); }
    if black_box(false) { ex_vd_ll_sl::<A16<6>>(); }
    if black_box(false) { ex_vd_ll_sl::<A16<8>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<0>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<1>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<2>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<3>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<4>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<5>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<6>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<8>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<10>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<12>>(); }
    if black_box(false) { ex_vd_ll_sl::<D8<16>>(); }
    if black_box(false) { ex_write_fmt_assert::<u8>(); }
    if black_box(false) { ex_write_fmt_assert::<u16>(); }
    if black_box(false) { ex_write_fmt_assert::<u32>(); }
    if black_box(false) { ex_write_fmt_assert::<u64>(); }
    if black_box(false) { ex_write_fmt_assert::<usize>(); }
    if black_box(false) { ex_write_fmt_assert::<u128>(); }
    if black_box(false) { ex_write_fmt_assert::<i64>(); }
    if black_box(false) { ex_write_fmt_assert::<String>(); }
    if black_box(false) { ex_write_fmt_assert::<A1<20>>(); }
    if black_box(false) { ex_write_fmt_assert::<A1<32>>(); }
    if black_box(false) { ex_write_fmt_assert::<A8<2>>(); }
    if black_box(false) { ex_write_fmt_assert::<A8<3>>(); }
    if black_box(false) { ex_write_fmt_assert::<A8<4>>(); }
    if black_box(false) { ex_write_fmt_assert::<D8<1>>(); }
    if black_box(false) { ex_write_fmt_assert::<D8<2>>(); }
    if black_box(false) { ex_btreeset_diff::<u8>(); }
    if black_box(false) { ex_btreeset_diff::<u16>(); }
    if black_box(false) { ex_btreeset_diff::<u32>(); }
    if black_box(false) { ex_btreeset_diff::<u64>(); }
    if black_box(false) { ex_btreeset_diff::<usize>(); }
    if black_box(false) { ex_btreeset_diff::<u128>(); }
    if black_box(false) { ex_btreeset_diff::<String>(); }
    if black_box(false) { ex_btreeset_diff::<A1<20>>(); }
    if black_box(false) { ex_btreeset_diff::<A1<32>>(); }
    if black_box(false) { ex_btreeset_diff::<A8<2>>(); }
    if black_box(false) { ex_btreeset_diff::<A8<3>>(); }
    if black_box(false) { ex_btreeset_diff::<A8<4>>(); }
    if black_box(false) { ex_btreeset_diff::<(u64, u64)>(); }
    if black_box(false) { ex_btreeset_diff::<(u32, u64)>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, String>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<u32, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, String>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<u64, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, String>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<usize, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, String>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<u128, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<String, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<String, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<String, String>(); }
    if black_box(false) { ex_btreemap_dbg::<String, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<String, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, String>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<20>, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, String>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A1<32>, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, String>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<2>, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, String>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<3>, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, ()>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, u64>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, u128>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, String>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<A8<4>, D8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), ()>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), u64>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), u128>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), String>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), Vec<u8>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), A8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), A8<4>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), A8<6>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), D8<1>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), D8<2>>(); }
    if black_box(false) { ex_btreemap_dbg::<(u64, u64), D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, ()>(); }
    if black_box(false) { ex_bt_from_iter::<u32, bool>(); }
    if black_box(false) { ex_bt_from_iter::<u32, u8>(); }
    if black_box(false) { ex_bt_from_iter::<u32, u32>(); }
    if black_box(false) { ex_bt_from_iter::<u32, u64>(); }
    if black_box(false) { ex_bt_from_iter::<u32, u128>(); }
    if black_box(false) { ex_bt_from_iter::<u32, String>(); }
    if black_box(false) { ex_bt_from_iter::<u32, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<u32, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, ()>(); }
    if black_box(false) { ex_bt_from_iter::<u64, bool>(); }
    if black_box(false) { ex_bt_from_iter::<u64, u8>(); }
    if black_box(false) { ex_bt_from_iter::<u64, u32>(); }
    if black_box(false) { ex_bt_from_iter::<u64, u64>(); }
    if black_box(false) { ex_bt_from_iter::<u64, u128>(); }
    if black_box(false) { ex_bt_from_iter::<u64, String>(); }
    if black_box(false) { ex_bt_from_iter::<u64, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<u64, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, ()>(); }
    if black_box(false) { ex_bt_from_iter::<usize, bool>(); }
    if black_box(false) { ex_bt_from_iter::<usize, u8>(); }
    if black_box(false) { ex_bt_from_iter::<usize, u32>(); }
    if black_box(false) { ex_bt_from_iter::<usize, u64>(); }
    if black_box(false) { ex_bt_from_iter::<usize, u128>(); }
    if black_box(false) { ex_bt_from_iter::<usize, String>(); }
    if black_box(false) { ex_bt_from_iter::<usize, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<usize, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, ()>(); }
    if black_box(false) { ex_bt_from_iter::<u128, bool>(); }
    if black_box(false) { ex_bt_from_iter::<u128, u8>(); }
    if black_box(false) { ex_bt_from_iter::<u128, u32>(); }
    if black_box(false) { ex_bt_from_iter::<u128, u64>(); }
    if black_box(false) { ex_bt_from_iter::<u128, u128>(); }
    if black_box(false) { ex_bt_from_iter::<u128, String>(); }
    if black_box(false) { ex_bt_from_iter::<u128, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<u128, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<String, ()>(); }
    if black_box(false) { ex_bt_from_iter::<String, bool>(); }
    if black_box(false) { ex_bt_from_iter::<String, u8>(); }
    if black_box(false) { ex_bt_from_iter::<String, u32>(); }
    if black_box(false) { ex_bt_from_iter::<String, u64>(); }
    if black_box(false) { ex_bt_from_iter::<String, u128>(); }
    if black_box(false) { ex_bt_from_iter::<String, String>(); }
    if black_box(false) { ex_bt_from_iter::<String, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<String, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<String, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<String, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<String, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<String, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<String, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<String, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, ()>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, bool>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, u8>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, u32>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, u64>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, u128>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, String>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<20>, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, ()>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, bool>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, u8>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, u32>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, u64>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, u128>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, String>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A1<32>, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), ()>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), bool>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), u8>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), u32>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), u64>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), u128>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), String>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<(u64, u64), D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), ()>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), bool>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), u8>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), u32>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), u64>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), u128>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), String>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<(u32, u64), D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, ()>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, bool>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, u8>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, u32>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, u64>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, u128>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, String>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<2>, D8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, ()>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, bool>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, u8>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, u32>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, u64>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, u128>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, String>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, Vec<u8>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A4<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<5>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<8>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<10>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<12>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, A8<16>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, D8<1>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, D8<2>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, D8<3>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, D8<4>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, D8<6>>(); }
    if black_box(false) { ex_bt_from_iter::<A8<3>, D8<8>>(); }
}
