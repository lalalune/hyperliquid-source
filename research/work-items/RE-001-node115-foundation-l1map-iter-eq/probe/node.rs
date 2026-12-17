//! Instances of the map comparison. Type and field names are stand-ins; only layouts and field order are evidence.
use base::L1Map;
use std::hint::black_box;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Side { A, B, C }

/// 48 bytes. The three-way option is compared first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Options { kind: Option<Side>, number: Option<u64>, text: Option<String>, flag: Option<bool>, other: Option<bool> }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Six { a: u64, b: u64, c: u64, d: u64, e: u64, f: u64 }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Two { a: u64, b: u64 }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Tag { One(u32), Two(u32, u64) }

/// The number and the tag form one nested struct: with both directly in Tagged the code differs.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Head { number: u64, tag: Tag }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Rest { small: u32, a: u64, b: u64, c: u64, d: u64 }

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Tagged { head: Head, rest: Rest }

macro_rules! instances {
    ($($iter:ident $map:ident: $key:ty, $value:ty;)*) => {
        $(
            #[inline(never)]
            pub fn $iter(a: &L1Map<$key, $value>, b: &L1Map<$key, $value>) -> bool { a.iter().eq(b.iter()) }
            #[inline(never)]
            pub fn $map(a: &L1Map<$key, $value>, b: &L1Map<$key, $value>) -> bool { a == b }
        )*
        pub fn keep() { $( black_box($iter as *const ()); black_box($map as *const ()); )* }
    };
}

instances! {
    eq_string_bool map_string_bool: String, bool;
    eq_hash20_byte map_hash20_byte: [u8; 20], u8;
    eq_string_option map_string_option: String, Option<String>;
    eq_u64_u64 map_u64_u64: u64, u64;
    eq_hash32_byte map_hash32_byte: [u8; 32], u8;
    eq_string_string map_string_string: String, String;
    eq_u32_two map_u32_two: u32, Two;
    eq_u32_u64 map_u32_u64: u32, u64;
    eq_u64_six map_u64_six: u64, Six;
    eq_string_u64 map_string_u64: String, u64;
    eq_string_options map_string_options: String, Options;
    eq_u64_tagged map_u64_tagged: u64, Tagged;
    eq_string_u32 map_string_u32: String, u32;
    eq_side_options map_side_options: Side, Options;
}
