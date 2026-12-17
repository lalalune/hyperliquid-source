//! Instances of the map comparisons. Type and field names are stand-ins; only layouts and field order are evidence.
use base::L1Map;
use std::cmp::Ordering;
use std::hint::black_box;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Side { A, B, C }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Switch { A, B }

/// 48 bytes. The three-way option is compared first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Options { kind: Option<Side>, number: Option<u64>, text: Option<String>, flag: Option<bool>, other: Option<bool> }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Three { a: u32, b: u32, c: u32 }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Wide { a: u64, b: u64, c: u64 }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Flags { on: bool, kind: u8 }

/// The smaller number is compared first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair { small: u32, large: u64 }

macro_rules! instances {
    ($op:ident $ret:ty; $($name:ident: $key:ty, $value:ty;)*) => {
        pub mod $op {
            use super::*;
            $(
                pub mod $name {
                    use super::*;
                    #[inline(never)]
                    pub fn iter(a: &L1Map<$key, $value>, b: &L1Map<$key, $value>) -> $ret { a.iter().$op(b.iter()) }
                    #[inline(never)]
                    pub fn map(a: &L1Map<$key, $value>, b: &L1Map<$key, $value>) -> $ret { a.$op(b) }
                }
            )*
            pub fn keep() { $( black_box($name::iter as *const ()); black_box($name::map as *const ()); )* }
        }
    };
}

instances! { eq bool;
    hash20_u64: [u8; 20], u64;
    hash20_u32: [u8; 20], u32;
    hash20_three: [u8; 20], Three;
    hash20_flags: [u8; 20], Option<Flags>;
    pair_u64: Pair, u64;
    u64_bool: u64, bool;
    u64_wide: u64, Wide;
}

instances! { cmp Ordering;
    string_u32: String, u32;
    string_option: String, Option<String>;
    string_u64: String, u64;
    hash20_u64: [u8; 20], u64;
    string_side: String, Side;
    u64_bool: u64, bool;
    switch_options: Switch, Options;
    hash20_bool: [u8; 20], bool;
    string_byte: String, u8;
    string_string: String, String;
    string_bool: String, bool;
    string_options: String, Options;
    hash32_bool: [u8; 32], bool;
}

pub fn keep() {
    eq::keep();
    cmp::keep();
}
