#![allow(dead_code)]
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
opaque!(#[derive(PartialEq, Eq, PartialOrd, Ord)] KWords<; N>([u64; N]));
opaque!(Owner<T; N>(T, [u64; N]));

pub struct DropWords<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for DropWords<N> {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
impl<'de, const N: usize> Deserialize<'de> for DropWords<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
        black_box((N, &mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct KDrop<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for KDrop<N> {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); }
}
impl<'de, const N: usize> Deserialize<'de> for KDrop<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
        black_box((N, &mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct K8(pub u64);
impl<'de> Deserialize<'de> for K8 {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
        black_box((&mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct K4(pub u32);
impl<'de> Deserialize<'de> for K4 {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (mut d, mut out) = (ManuallyDrop::new(d), MaybeUninit::uninit());
        black_box((&mut d as *mut _, out.as_mut_ptr()));
        unsafe { out.assume_init() }
    }
}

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
