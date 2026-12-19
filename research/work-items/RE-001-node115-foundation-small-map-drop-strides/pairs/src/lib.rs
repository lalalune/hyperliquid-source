//! Stand-ins for the unknown key and value types, and the crate that first
//! instantiates `Vec` growth and sorting for them. Size, alignment, ordering
//! and drop are modelled; `deserialize` is opaque and must not be run.
use serde::de::{Deserialize, Deserializer};
use small_map::SmallMap;
use std::{collections::{BTreeMap, VecDeque}, hint::black_box, mem::{ManuallyDrop, MaybeUninit}};

macro_rules! opaque {
    ($(#[$m:meta])* $name:ident<$($t:ident)?; $n:ident>($($body:ty),+)) => {
        $(#[$m])*
        pub struct $name<$($t,)? const $n: usize>($($body),+);
        impl<'de, $($t,)? const $n: usize> Deserialize<'de> for $name<$($t,)? $n> {
            #[inline(never)]
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
                black_box(($n, &mut d as *mut _, out.as_mut_ptr()));
                unsafe { out.assume_init() }
            }
        }
    };
}
opaque!(Words<; N>([u64; N]));
opaque!(Halves<; N>([u32; N]));
opaque!(#[derive(PartialEq, Eq, PartialOrd, Ord)] Bytes<; N>([u8; N]));
opaque!(Owner<T; N>(T, [u64; N]));
opaque!(#[repr(C)] Row<; N>([u64; 6], Vec<u64>, [u64; 2], Option<Vec<[u64; 4]>>, [u64; N]));

macro_rules! models {
    ($($name:ident: $k:ty, $v:ty;)*) => { $(
        pub mod $name {
            use super::*;
            pub fn push(pairs: &mut Vec<($k, $v)>, pair: ($k, $v)) { pairs.push(pair) }
            pub fn from_pairs(pairs: Vec<($k, $v)>) -> Option<SmallMap<$k, $v>> { small_map::build(pairs) }
        }
    )* };
}
include!("../../models.rs");
