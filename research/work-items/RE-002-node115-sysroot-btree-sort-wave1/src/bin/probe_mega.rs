#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

macro_rules! def_c {
    ($name:ident, $align:literal, $size:literal) => {
        #[repr(C, align($align))]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        struct $name([u8; $size]);
        impl Default for $name { fn default() -> Self { Self([0u8; $size]) } }
    };
}
macro_rules! def_d {
    ($name:ident, $align:literal, $size:literal) => {
        #[repr(C, align($align))]
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
        struct $name([u8; $size]);
        impl Default for $name { fn default() -> Self { Self([0u8; $size]) } }
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) { black_box(&self.0); }
        }
    };
}

def_c!(C8, 8, 8);
def_c!(C16, 8, 16);
def_c!(C20, 1, 20);
def_c!(C24, 8, 24);
def_c!(C32, 8, 32);
def_c!(C40, 8, 40);
def_c!(C48, 8, 48);
def_c!(C56, 8, 56);
def_c!(C64, 8, 64);
def_c!(C72, 8, 72);
def_c!(C80, 8, 80);
def_c!(C96, 8, 96);
def_c!(C112, 8, 112);
def_c!(C128, 8, 128);
def_c!(C144, 8, 144);
def_c!(C160, 8, 160);
def_c!(C192, 8, 192);
def_c!(C224, 8, 224);
def_c!(C256, 8, 256);
def_c!(C320, 8, 320);
def_c!(C384, 8, 384);
def_c!(C512, 8, 512);
def_d!(D16, 8, 16);
def_d!(D24, 8, 24);
def_d!(D32, 8, 32);
def_d!(D48, 8, 48);
def_d!(D64, 8, 64);
def_d!(D80, 8, 80);
def_d!(D96, 8, 96);
def_d!(D128, 8, 128);
def_d!(D160, 8, 160);
def_d!(D192, 8, 192);
def_d!(D256, 8, 256);
def_d!(D384, 8, 384);

#[inline(never)]
fn ex_btree<K: Default + Clone + Ord, V: Default + Clone>() {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    m.insert(black_box(K::default()), black_box(V::default()));
    let _ = black_box(m.entry(black_box(K::default())).or_insert_with(V::default));
    let _ = black_box(m.get(black_box(&K::default())));
    let _ = black_box(m.get_mut(black_box(&K::default())));
    let _ = black_box(m.remove(black_box(&K::default())));
    let _ = black_box(m.pop_first());
    let _ = black_box(m.pop_last());
    for kv in m.iter() { black_box(kv); }
    for kv in m.iter_mut() { black_box(kv); }
    for kv in m.range(black_box(K::default())..) { black_box(kv); }
    let c = m.clone();
    let s = m.split_off(black_box(&K::default()));
    black_box((c, s));
    let m2: BTreeMap<K, V> = black_box(Vec::<(K, V)>::new()).into_iter().collect();
    black_box(m2);
}

#[inline(never)]
fn ex_set_vdq<K: Default + Clone + Ord>() {
    let mut s: BTreeSet<K> = BTreeSet::new();
    s.insert(black_box(K::default()));
    let _ = black_box(s.remove(black_box(&K::default())));
    let _ = black_box(s.contains(black_box(&K::default())));
    for x in s.iter() { black_box(x); }
    black_box(s.clone());
    let mut d: VecDeque<K> = VecDeque::new();
    d.reserve(black_box(16));
    d.push_back(black_box(K::default()));
    d.push_front(black_box(K::default()));
    d.insert(black_box(0), black_box(K::default()));
    let _ = black_box(d.remove(black_box(0)));
    let _ = black_box(d.pop_front());
    let _ = black_box(d.pop_back());
    let mut v: Vec<K> = Vec::new();
    v.push(black_box(K::default()));
    v.sort();
    v.sort_unstable();
    black_box((d, v));
}

fn main() {

    ex_set_vdq::<C8>();
    ex_btree::<u64, C8>();
    ex_btree::<C20, C8>();
    ex_btree::<String, C8>();
    ex_set_vdq::<C16>();
    ex_btree::<u64, C16>();
    ex_btree::<C20, C16>();
    ex_btree::<String, C16>();
    ex_set_vdq::<C20>();
    ex_btree::<u64, C20>();
    ex_btree::<C20, C20>();
    ex_btree::<String, C20>();
    ex_set_vdq::<C24>();
    ex_btree::<u64, C24>();
    ex_btree::<C20, C24>();
    ex_btree::<String, C24>();
    ex_set_vdq::<C32>();
    ex_btree::<u64, C32>();
    ex_btree::<C20, C32>();
    ex_btree::<String, C32>();
    ex_set_vdq::<C40>();
    ex_btree::<u64, C40>();
    ex_btree::<C20, C40>();
    ex_btree::<String, C40>();
    ex_set_vdq::<C48>();
    ex_btree::<u64, C48>();
    ex_btree::<C20, C48>();
    ex_btree::<String, C48>();
    ex_set_vdq::<C56>();
    ex_btree::<u64, C56>();
    ex_btree::<C20, C56>();
    ex_btree::<String, C56>();
    ex_set_vdq::<C64>();
    ex_btree::<u64, C64>();
    ex_btree::<C20, C64>();
    ex_btree::<String, C64>();
    ex_set_vdq::<C72>();
    ex_btree::<u64, C72>();
    ex_btree::<C20, C72>();
    ex_btree::<String, C72>();
    ex_set_vdq::<C80>();
    ex_btree::<u64, C80>();
    ex_btree::<C20, C80>();
    ex_btree::<String, C80>();
    ex_set_vdq::<C96>();
    ex_btree::<u64, C96>();
    ex_btree::<C20, C96>();
    ex_btree::<String, C96>();
    ex_set_vdq::<C112>();
    ex_btree::<u64, C112>();
    ex_btree::<C20, C112>();
    ex_btree::<String, C112>();
    ex_set_vdq::<C128>();
    ex_btree::<u64, C128>();
    ex_btree::<C20, C128>();
    ex_btree::<String, C128>();
    ex_set_vdq::<C144>();
    ex_btree::<u64, C144>();
    ex_btree::<C20, C144>();
    ex_btree::<String, C144>();
    ex_set_vdq::<C160>();
    ex_btree::<u64, C160>();
    ex_btree::<C20, C160>();
    ex_btree::<String, C160>();
    ex_set_vdq::<C192>();
    ex_btree::<u64, C192>();
    ex_btree::<C20, C192>();
    ex_btree::<String, C192>();
    ex_set_vdq::<C224>();
    ex_btree::<u64, C224>();
    ex_btree::<C20, C224>();
    ex_btree::<String, C224>();
    ex_set_vdq::<C256>();
    ex_btree::<u64, C256>();
    ex_btree::<C20, C256>();
    ex_btree::<String, C256>();
    ex_set_vdq::<C320>();
    ex_btree::<u64, C320>();
    ex_btree::<C20, C320>();
    ex_btree::<String, C320>();
    ex_set_vdq::<C384>();
    ex_btree::<u64, C384>();
    ex_btree::<C20, C384>();
    ex_btree::<String, C384>();
    ex_set_vdq::<C512>();
    ex_btree::<u64, C512>();
    ex_btree::<C20, C512>();
    ex_btree::<String, C512>();
    ex_set_vdq::<D16>();
    ex_btree::<u64, D16>();
    ex_btree::<C20, D16>();
    ex_btree::<String, D16>();
    ex_set_vdq::<D24>();
    ex_btree::<u64, D24>();
    ex_btree::<C20, D24>();
    ex_btree::<String, D24>();
    ex_set_vdq::<D32>();
    ex_btree::<u64, D32>();
    ex_btree::<C20, D32>();
    ex_btree::<String, D32>();
    ex_set_vdq::<D48>();
    ex_btree::<u64, D48>();
    ex_btree::<C20, D48>();
    ex_btree::<String, D48>();
    ex_set_vdq::<D64>();
    ex_btree::<u64, D64>();
    ex_btree::<C20, D64>();
    ex_btree::<String, D64>();
    ex_set_vdq::<D80>();
    ex_btree::<u64, D80>();
    ex_btree::<C20, D80>();
    ex_btree::<String, D80>();
    ex_set_vdq::<D96>();
    ex_btree::<u64, D96>();
    ex_btree::<C20, D96>();
    ex_btree::<String, D96>();
    ex_set_vdq::<D128>();
    ex_btree::<u64, D128>();
    ex_btree::<C20, D128>();
    ex_btree::<String, D128>();
    ex_set_vdq::<D160>();
    ex_btree::<u64, D160>();
    ex_btree::<C20, D160>();
    ex_btree::<String, D160>();
    ex_set_vdq::<D192>();
    ex_btree::<u64, D192>();
    ex_btree::<C20, D192>();
    ex_btree::<String, D192>();
    ex_set_vdq::<D256>();
    ex_btree::<u64, D256>();
    ex_btree::<C20, D256>();
    ex_btree::<String, D256>();
    ex_set_vdq::<D384>();
    ex_btree::<u64, D384>();
    ex_btree::<C20, D384>();
    ex_btree::<String, D384>();
    ex_set_vdq::<(C20, u64)>();
    ex_btree::<(C20, u64), ()>();
    ex_btree::<(C20, u64), bool>();
    ex_btree::<(C20, u64), u8>();
    ex_btree::<(C20, u64), u32>();
    ex_btree::<(C20, u64), u64>();
    ex_btree::<(C20, u64), i64>();
    ex_btree::<(C20, u64), usize>();
    ex_btree::<(C20, u64), C20>();
    ex_btree::<(C20, u64), C32>();
    ex_btree::<(C20, u64), String>();
    ex_btree::<(C20, u64), C48>();
    ex_btree::<(C20, u64), C64>();
    ex_btree::<(C20, u64), C96>();
    ex_btree::<(C20, u64), C128>();
    ex_btree::<(C20, u64), D32>();
    ex_btree::<(C20, u64), D64>();
    ex_set_vdq::<(u64, u64)>();
    ex_btree::<(u64, u64), ()>();
    ex_btree::<(u64, u64), bool>();
    ex_btree::<(u64, u64), u8>();
    ex_btree::<(u64, u64), u32>();
    ex_btree::<(u64, u64), u64>();
    ex_btree::<(u64, u64), i64>();
    ex_btree::<(u64, u64), usize>();
    ex_btree::<(u64, u64), C20>();
    ex_btree::<(u64, u64), C32>();
    ex_btree::<(u64, u64), String>();
    ex_btree::<(u64, u64), C48>();
    ex_btree::<(u64, u64), C64>();
    ex_btree::<(u64, u64), C96>();
    ex_btree::<(u64, u64), C128>();
    ex_btree::<(u64, u64), D32>();
    ex_btree::<(u64, u64), D64>();
    ex_set_vdq::<(C20, u32)>();
    ex_btree::<(C20, u32), ()>();
    ex_btree::<(C20, u32), bool>();
    ex_btree::<(C20, u32), u8>();
    ex_btree::<(C20, u32), u32>();
    ex_btree::<(C20, u32), u64>();
    ex_btree::<(C20, u32), i64>();
    ex_btree::<(C20, u32), usize>();
    ex_btree::<(C20, u32), C20>();
    ex_btree::<(C20, u32), C32>();
    ex_btree::<(C20, u32), String>();
    ex_btree::<(C20, u32), C48>();
    ex_btree::<(C20, u32), C64>();
    ex_btree::<(C20, u32), C96>();
    ex_btree::<(C20, u32), C128>();
    ex_btree::<(C20, u32), D32>();
    ex_btree::<(C20, u32), D64>();
    ex_set_vdq::<(C20, C20)>();
    ex_btree::<(C20, C20), ()>();
    ex_btree::<(C20, C20), bool>();
    ex_btree::<(C20, C20), u8>();
    ex_btree::<(C20, C20), u32>();
    ex_btree::<(C20, C20), u64>();
    ex_btree::<(C20, C20), i64>();
    ex_btree::<(C20, C20), usize>();
    ex_btree::<(C20, C20), C20>();
    ex_btree::<(C20, C20), C32>();
    ex_btree::<(C20, C20), String>();
    ex_btree::<(C20, C20), C48>();
    ex_btree::<(C20, C20), C64>();
    ex_btree::<(C20, C20), C96>();
    ex_btree::<(C20, C20), C128>();
    ex_btree::<(C20, C20), D32>();
    ex_btree::<(C20, C20), D64>();
}
