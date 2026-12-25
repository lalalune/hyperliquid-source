//! Numbers of the visor time-lock files, as node #115 collects them at 0x5961a30.
mod jem_shim;

use anyhow::{Error, anyhow};
use base::critical;
use std::{hint::black_box, path::Path};

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Opaque work that may unwind, for the stand-ins in `base`.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

fn last_component<P: AsRef<Path> + ?Sized>(path: &P) -> Option<&str> {
    path.as_ref().file_name()?.to_str()
}

/// The last component of a path, or the whole path if it has none in UTF-8.
fn file_name<P: AsRef<str> + AsRef<Path> + ?Sized>(path: &P) -> &str {
    last_component(path).unwrap_or_else(|| path.as_ref())
}

/// Numbers of the files whose name is a number and the suffix. Other numbers are reported and skipped.
#[inline(never)]
pub fn file_numbers(files: Vec<String>, suffix: &str) -> Vec<u64> {
    files
        .into_iter()
        .filter_map(|fln| {
            file_name(&fln)
                .strip_suffix(suffix)?
                .parse::<u64>()
                .inspect_err(|e| critical!("skipping bad file {fln}: {e:?}"))
                .ok()
        })
        .collect()
}

/// More messages, so that the formatting call stays shared.
#[inline(never)]
pub fn other_errors(a: &str, b: u64) -> [Error; 3] {
    [anyhow!("other {a}"), anyhow!("{b} others"), anyhow!("none")]
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);

fn main() {
    black_box(file_numbers as *const ());
    black_box(other_errors as *const ());
    black_box([f0, f1, f2, f3, f4, f5, f6, f7, f8, f9]);
}
