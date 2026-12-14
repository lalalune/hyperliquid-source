//! std-only drop glue for BTreeMaps whose values hold a Vec-capacity-niche enum (Vec variant first) of a Vec
//! or a nested BTreeMap, Option<BTreeMap>, BTreeMap<[u8; 32], String> and BTreeMap<u64, V>::remove instances, with key
//! and value layouts solved from residual node #115 FDEs (btdrops package). One user per instantiation.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap};

pub type K20 = [u8; 20];
pub type EA = Result<(Vec<[u64; 2]>, u64), BTreeMap<u64, u64>>;
pub type EB = Result<(Vec<u64>, u64), BTreeMap<u64, [u64; 4]>>;
pub type EC = Result<(Vec<[u64; 2]>, u64), BTreeMap<u32, [u64; 5]>>;
pub type OM = Option<BTreeMap<[u64; 4], [u64; 4]>>;
pub type V56B = (EB, [u64; 3]);
pub type V56C = (EC, [u64; 3]);
pub type V64 = (String, EB, u64);

macro_rules! dp {
    ($($t:ty),* $(,)?) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* };
}

#[inline(never)]
pub fn glue() {
    dp!(EA, EB, OM);
    dp!(BTreeMap<K20, EA>, btree_map::IntoIter<K20, EA>);
    dp!(BTreeMap<K20, V56B>, btree_map::IntoIter<K20, V56B>);
    dp!(BTreeMap<[u64; 2], V56C>, btree_map::IntoIter<[u64; 2], V56C>);
    dp!(BTreeMap<u32, V64>, btree_map::IntoIter<u32, V64>);
    dp!(BTreeMap<[u8; 32], String>);
    dp!(BTreeMap<[u64; 4], Vec<u8>>);
}

macro_rules! rmv {
    ($($f:ident: $v:ty),* $(,)?) => { $(
        #[inline(never)]
        pub fn $f(m: &mut BTreeMap<u64, $v>, k: u64) -> Option<$v> { m.remove(&k) }
    )* };
}
rmv!(rm_a: [u32; 4], rm_b: (u32, u32, u32, u32), rm_c: (u32, [u32; 3]), rm_d: ([u32; 2], [u32; 2]), rm_e: (f32, f32, f32, f32),
     rm_f: (char, u32, u32, u32), rm_g: ([u16; 2], u32, u32, u32), rm_h: (u32, u32, [u16; 4]), rm_i: [char; 4]);

pub fn run_all(n: usize) -> usize {
    glue();
    let k = n as u64;
    let mut t = 0usize;
    macro_rules! go { ($($f:ident: $v:expr),*) => { $( {
        let mut m = BTreeMap::new();
        m.insert(k, $v);
        t += black_box($f(black_box(&mut m), k)).is_some() as usize;
    } )* }; }
    let x = n as u32;
    go!(rm_a: [x; 4], rm_b: (x, x, x, x), rm_c: (x, [x; 3]), rm_d: ([x; 2], [x; 2]), rm_e: (1.0, 2.0, 3.0, x as f32),
        rm_f: ('a', x, x, x), rm_g: ([x as u16; 2], x, x, x), rm_h: (x, x, [x as u16; 4]), rm_i: ['b'; 4]);
    t
}
