//! Callers that make rustc emit the copies of nested L1Map rows. The types are layout stand-ins.
//! Each file in bin is compiled alone at the codegen-unit counts of units.json: rustc groups generic functions
//! by defining module and merges the smallest groups, and that decides which closures are inlined before ThinLTO.
pub use crate::l1_map::L1Map;
pub use std::collections::VecDeque;
pub use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

/// One byte, three ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Three { A, B, C }

/// One field and a derived copy. The node moves a copied inner map through one more temporary than a bare map needs.
#[derive(Clone)]
pub struct One<T>(pub T);

macro_rules! trees {
    ($($name:ident: $key:ty => $value:ty;)*) => {
        $(pub mod $name {
            use $crate::layouts::*;
            pub fn map(map: &L1Map<$key, $value>) -> L1Map<$key, $value> { map.clone() }
        })*
        pub fn main() { $($crate::layouts::black_box($name::map as *const ());)* }
    };
}
