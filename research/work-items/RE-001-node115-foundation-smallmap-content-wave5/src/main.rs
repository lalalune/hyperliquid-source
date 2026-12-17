#![allow(dead_code)]
use serde::Deserialize;
use small_map::SmallMap;
use std::{alloc::{GlobalAlloc, Layout}, collections::{BTreeMap, VecDeque}, hint::black_box};
#[allow(unused_imports)]
use pairs::*;

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { malloc(l.size()) }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), 0) }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Untag<K: Ord, V> {
    A(SmallMap<K, V>),
    B(u64),
}

#[derive(Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum AdjTag<K: Ord, V> {
    A(SmallMap<K, V>),
    B(u64),
}

#[derive(Deserialize)]
pub struct Flat<K: Ord, V> {
    #[serde(flatten)]
    pub m: SmallMap<K, V>,
}

macro_rules! models {
    ($($name:ident: $k:ty, $v:ty;)*) => {
        $(
            pub mod $name {
                use super::*;
                #[inline(never)]
                pub fn rmp_untag(b: &[u8]) -> Result<Untag<$k, $v>, rmp_serde::decode::Error> {
                    rmp_serde::from_slice(b)
                }
                #[inline(never)]
                pub fn rmp_adj(b: &[u8]) -> Result<AdjTag<$k, $v>, rmp_serde::decode::Error> {
                    rmp_serde::from_slice(b)
                }
                #[inline(never)]
                pub fn rmp_flat(b: &[u8]) -> Result<Flat<$k, $v>, rmp_serde::decode::Error> {
                    rmp_serde::from_slice(b)
                }
                #[inline(never)]
                pub fn json_untag(s: &str) -> Result<Untag<$k, $v>, serde_json::Error> {
                    serde_json::from_str(s)
                }
                #[inline(never)]
                pub fn json_adj(s: &str) -> Result<AdjTag<$k, $v>, serde_json::Error> {
                    serde_json::from_str(s)
                }
                #[inline(never)]
                pub fn json_flat(s: &str) -> Result<Flat<$k, $v>, serde_json::Error> {
                    serde_json::from_str(s)
                }
            }
        )*
        fn main() {
            let b: &[u8] = black_box(&[]);
            let s: &str = black_box("");
            $(
                let _ = black_box($name::rmp_untag(b));
                let _ = black_box($name::rmp_adj(b));
                let _ = black_box($name::rmp_flat(b));
                let _ = black_box($name::json_untag(s));
                let _ = black_box($name::json_adj(s));
                let _ = black_box($name::json_flat(s));
            )*
        }
    };
}
include!("../models.rs");
