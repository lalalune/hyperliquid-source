// MIT. Only a compiler probe. No FFI call is executed.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

mod ffi {
    #[allow(non_camel_case_types)]
    pub type rocksdb_column_family_handle_t = std::ffi::c_void;
    unsafe extern "C" {
        pub fn rocksdb_column_family_handle_destroy(v: *mut rocksdb_column_family_handle_t);
    }
}

include!(env!("ROCKS_COLUMN"));

#[path = "../../../src/node115-db/src/snapshot.rs"]
mod snapshot;

#[repr(C)]
pub struct Extended(snapshot::Record, u64);
pub type Input = ([u8; 20], Extended);
type Properties = BTreeMap<&'static str, Option<String>>;
type Families = BTreeMap<String, ColumnFamily>;

#[inline(never)]
fn drop_properties(value: Properties) {
    drop(value)
}

#[inline(never)]
fn clear_families(map: &mut Families) {
    map.clear()
}

#[inline(never)]
fn drop_input(rows: std::vec::IntoIter<Input>) {
    drop(rows)
}

fn main() {
    black_box(SingleThreaded::new_cf_map_internal as fn(BTreeMap<String, *mut std::ffi::c_void>) -> SingleThreaded);
    black_box(SingleThreaded::drop_all_cfs_internal as fn(&mut SingleThreaded));
    black_box(std::mem::drop::<Extended> as fn(Extended));
    black_box(std::mem::drop::<snapshot::Record> as fn(snapshot::Record));
    black_box(drop_properties as fn(Properties));
    black_box(clear_families as fn(&mut Families));
    black_box(drop_input as fn(std::vec::IntoIter<Input>));
}
