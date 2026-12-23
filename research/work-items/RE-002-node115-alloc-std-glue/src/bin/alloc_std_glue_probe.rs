//! Probe for std-only alloc glue of node #115:
//! - a BTreeSet<String> of file names collected from a BTreeSet<String> of paths, the shape node #115 collects at
//!   0x15b54d0 (BTreeSet::from_iter) through 0x153f7b0 (Vec::from_iter) and 0x155ca60 (Map::fold);
//! - the drop of a BTreeMap with a one-byte key and a Box<dyn _> value (u8 and dyn Any are layout stand-ins);
//! - the filter that drops "--backup-logs" from a whitespace-split command line (node #115 0x15325d0,
//!   called from the restart command builder at base/src/production.rs:106).
//! Compiled for static comparison with node #115 only; it is never run.
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::path::Path;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn paths(text: &str) -> BTreeSet<String> {
    text.split('/').map(str::to_owned).collect()
}

#[inline(never)]
pub fn file_names(paths: BTreeSet<String>) -> BTreeSet<String> {
    paths
        .into_iter()
        .map(|p| Path::new(&p).file_name().and_then(|f| f.to_str()).unwrap_or(&p).to_string())
        .collect()
}

#[inline(never)]
pub fn boxes(n: u8) -> BTreeMap<u8, Box<dyn Any>> {
    (0..n).map(|i| (i, Box::new(u64::from(i)) as Box<dyn Any>)).collect()
}

#[inline(never)]
pub fn take(mut map: BTreeMap<u8, Box<dyn Any>>, key: u8) -> Option<Box<dyn Any>> {
    map.remove(&key)
}

#[inline(never)]
pub fn strip_backup_logs(cmd: &str) -> String {
    cmd.split_whitespace().filter(|a| *a != "--backup-logs").collect::<Vec<_>>().join(" ")
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    black_box(file_names(paths(&arguments[0])));
    let map = boxes(arguments.len() as u8);
    black_box(take(boxes(3), arguments.len() as u8));
    drop(black_box(map));
    black_box(strip_backup_logs(&arguments[0]));
}
