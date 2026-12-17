//! Reconstruction of bulk map construction with structural row layouts.
use node115_base::l1_map::L1Map;
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Inner = L1Map<u64, [u64; 3]>;
type Large = L1Map<u64, [u64; 12]>;
type Nested = L1Map<u64, Inner>;
type Entries = Vec<L1Map<u64, [u64; 75]>>;
macro_rules! retain {
    ($($id:ident:$key:ty,$value:ty;)*)=>{
        $(
        #[allow(non_snake_case)]
        mod $id {
            use super::*;
            pub(super) static BUILD:fn(Vec<($key,$value)>)->Option<L1Map<$key,$value>>=L1Map::from_unique_rows;
        }
        )*
        pub fn retain(){
            $(
                black_box(&$id::BUILD);
            )*
        }
    };
}
retain! {
    CASE000: String, String;
    CASE001: Vec<u8>, Vec<u8>;
    CASE002: [u8; 20], ();
    CASE003: [u8; 20], [u64; 1];
    CASE004: [u8; 20], [u64; 6];
    CASE005: [u8; 20], u32;
    CASE006: [u8; 20], u64;
    CASE007: i32, Option<u64>;
    CASE008: i32, [u64; 2];
    CASE009: i32, [u64; 4];
    CASE010: i32, u64;
    CASE011: u32, [u64; 1];
    CASE012: u32, f64;
    CASE013: u64, (Entries, [u64; 2]);
    CASE014: u64, (Inner, Large, u64);
    CASE015: u64, (Nested, Inner, [u64; 3]);
    CASE016: u64, (u64, u32);
    CASE017: u64, Vec<u64>;
    CASE018: u64, [u32; 2];
    CASE019: u64, [u32; 6];
    CASE020: u64, [u64; 11];
    CASE021: u64, [u64; 13];
    CASE022: u64, [u64; 1];
    CASE023: u64, [u64; 22];
    CASE024: u64, [u64; 2];
    CASE025: u64, [u64; 4];
    CASE026: u64, [u64; 6];
    CASE027: u64, [u64; 8];
    CASE028: u64, [u64; 9];
    CASE029: u64, [u8; 21];
    CASE030: u64, bool;
    CASE031: u64, f64;
    CASE032: u64, std::num::NonZeroU64;
    CASE033: u64, u32;
}
