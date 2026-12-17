#![forbid(unsafe_code)]
//! Probe for residual 0x5165970: BTreeMap<K, Arc<V>>::from_iter over
//! [K; 2].into_iter().map(|k| (k, Arc::new(open(ctx, k, s)))), with K a
//! 1 byte enum (3 values) and V a value whose drop may unwind. This crate keeps
//! the default 16 codegen units; the ballast module keeps the alloc::vec,
//! core::iter::adapters::map and btree::map CGUs above the non-incremental
//! minimum CGU size so they are not merged (the target has Vec collect, Map
//! fold and from_iter as separate functions).
pub mod db {
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum E3 {
    A,
    B,
    C,
}

#[derive(Debug)]
pub struct Db {
    pub name: String,
    pub v: Vec<u64>,
    pub w: [u64; 4],
    pub k: E3,
}

impl Drop for Db {
    fn drop(&mut self) {
        close(self.w[0]);
    }
}

#[inline(never)]
pub fn close(x: u64) {
    if x == 7 {
        panic!("close");
    }
}

pub struct Ctx {
    pub base: u64,
}

#[inline(never)]
pub fn open(c: &Ctx, k: E3, s: &str) -> Db {
    Db { name: s.to_string(), v: vec![c.base], w: [c.base; 4], k }
}

}

pub mod hub {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use crate::db::*;

#[inline(never)]
pub fn build_map(c: &Ctx, s: &str, all: bool) -> BTreeMap<E3, Arc<Db>> {
    let f = |k| (k, Arc::new(open(c, k, s)));
    if all {
        [E3::A, E3::B].into_iter().map(f).collect()
    } else {
        [E3::B, E3::C].into_iter().map(f).collect()
    }
}
}

pub use db::Ctx;

pub mod ballast {
    use std::collections::BTreeMap;
    use std::hint::black_box;

    macro_rules! ty {
        ($($t:ident),*) => {
            $(
                #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
                pub struct $t(pub u64);
            )*
            #[inline(never)]
            pub fn run(n: u64) -> usize {
                let mut acc = 0;
                $(
                    let v: Vec<$t> = (0..n).map($t).collect();
                    let m: BTreeMap<$t, String> = v.iter().map(|x| (*x, x.0.to_string())).collect();
                    acc += black_box(&m).len() + black_box(&v).len();
                )*
                acc
            }
        };
    }
    ty!(B0, B1, B2, B3, B4, B5, B6, B7, B8, B9, B10, B11, B12, B13, B14, B15);
}
pub use hub::build_map;
