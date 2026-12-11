//! Bulk rmp-serde instantiations so the `rmp_serde` encode code-generation unit
//! is large enough to stay separate from the `alloc` helper units, as in a
//! large crate (rustc merges code-generation units below its minimum size).
#![allow(dead_code)]
use serde::Serialize;
use std::collections::BTreeMap;
use std::hint::black_box;

macro_rules! bulk {
    ($($T:ident { $($f:ident : $ty:ty),* })*) => {
        $(
            #[derive(Serialize, Default, Clone)]
            pub struct $T { $(pub $f: $ty),* }
        )*
        #[inline(never)]
        pub fn run_all() {
            $(
                let v = vec![$T::default()];
                let _ = black_box(rmp_serde::to_vec(black_box(&v)));
                let _ = black_box(rmp_serde::to_vec_named(black_box(&v)));
                let mut m = BTreeMap::new();
                m.insert(1u64, $T::default());
                let _ = black_box(rmp_serde::to_vec(black_box(&m)));
                let _ = black_box(rmp_serde::to_vec(black_box(&crate::pairstore::UnknownLen(std::slice::from_ref(&v)))));
                let _ = black_box(rmp_serde::to_vec(black_box(&crate::pairstore::UnknownLen(std::slice::from_ref(&m)))));
                let inner = crate::pairstore::UnknownLen(std::slice::from_ref(&v));
                let _ = black_box(rmp_serde::to_vec(black_box(&crate::pairstore::UnknownLen(std::slice::from_ref(&inner)))));
            )*
        }
    };
}
bulk! {
    B01 { a: u64, b: String }
    B02 { a: u32, b: Vec<u64> }
    B03 { a: Option<u64>, b: bool, c: String }
    B04 { a: i64, b: u8, c: Vec<String> }
    B05 { a: u16, b: Option<String> }
    B06 { a: (u64, u64), b: String }
    B07 { a: Vec<(u64, String)>, b: u32 }
    B08 { a: BTreeMap<String, u64>, b: u64 }
    B09 { a: [u8; 20], b: u64 }
    B10 { a: Option<Vec<u64>>, b: i32 }
    B11 { a: f64, b: String, c: u64 }
    B12 { a: Vec<Vec<u8>>, b: bool }
    B13 { a: u128, b: Option<u32> }
    B14 { a: Vec<Option<u64>>, b: String }
    B15 { a: BTreeMap<u64, Vec<u64>>, b: u8 }
    B16 { a: (String, u32), b: Vec<bool> }
}
