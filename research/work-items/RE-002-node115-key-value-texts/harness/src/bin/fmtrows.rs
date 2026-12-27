//! "key:value" texts collected from the rows of a borrowed ring-or-tree map. Compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("../inc/l1.rs");
type Map = L1Map<String, String>;
pub fn f1(m: &Map) -> Vec<String> { m.iter().map(|(k, v)| format!("{k}:{v}")).collect() }
pub fn f2(m: &Map) -> Vec<String> { b(1u8); m.iter().map(|(k, v)| format!("{}:{}", k, v)).collect() }
pub fn f3(m: &Map) -> usize { m.iter().map(|(k, v)| k.len() ^ v.len()).sum() }
pub fn f4(m: &Map) -> Vec<&String> { b(2u8); m.iter().map(|(k, _)| k).collect() }
fn main() { b(f1 as fn(&Map) -> _); b(f2 as fn(&Map) -> _); b(f3 as fn(&Map) -> _); b(f4 as fn(&Map) -> Vec<&String>); }
