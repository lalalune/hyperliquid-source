#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path="base/src/l1_map/entry.rs"]
mod l1_map;
mod entry_insert;
use l1_map::Entry;
type Value = (String,String,Option<String>,Vec<String>,u64,u64);
fn main(){std::hint::black_box(Entry::<u64,Value>::insert_entry as *const ());}
