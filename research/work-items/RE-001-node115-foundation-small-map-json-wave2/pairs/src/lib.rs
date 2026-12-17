//! Stand-in key and value models for node #115 SmallMap JSON reader Wave 2.
//! Size, alignment, ordering, niche, and drop are modelled; `deserialize` is opaque
//! and never executed.
use serde::de::{Deserialize, Deserializer};
use small_map::SmallMap;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    mem::{ManuallyDrop, MaybeUninit},
    num::NonZeroU64,
};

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

macro_rules! opaque_scalar {
    ($name:ident, $ty:ty, $tag:expr) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub $ty);
        impl<'de> Deserialize<'de> for $name {
            #[inline(never)]
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::<Result<Self, D::Error>>::uninit());
                black_box(($tag, &mut d as *mut _, out.as_mut_ptr()));
                unsafe { out.assume_init() }
            }
        }
    };
}

opaque_scalar!(S8, u64, 8usize);
opaque_scalar!(S2, u16, 2usize);

opaque!(#[derive(PartialEq, Eq, PartialOrd, Ord)] Words<; N>([u64; N]));
opaque!(#[derive(PartialEq, Eq, PartialOrd, Ord)] Halves<; N>([u32; N]));
opaque!(#[derive(PartialEq, Eq, PartialOrd, Ord)] Bytes<; N>([u8; N]));
opaque!(#[derive(PartialEq, Eq, PartialOrd, Ord)] Owner<T; N>(T, [u64; N]));

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct DropCopy<const N: usize>([u64; N]);
impl<const N: usize> Drop for DropCopy<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
impl<'de, const N: usize> Deserialize<'de> for DropCopy<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
        black_box((N, &mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
}

pub type Nz = NonZeroU64;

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
