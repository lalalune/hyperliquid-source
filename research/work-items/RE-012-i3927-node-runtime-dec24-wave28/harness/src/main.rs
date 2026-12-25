//! Start-up end height over the replica command directories, as node #115 computes it at 0x595b1a0.
mod jem_shim;

use anyhow::{Error, anyhow};
use base::{dirs::DIRS, fu, sat::SatAdd};
use std::{hint::black_box, num::ParseIntError, path::Path};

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

const REPLICA_CMDS: &str = "replica_cmds";

fn file_name(path: &str) -> Option<&str> {
    Path::new(path).file_name()?.to_str()
}

/// The name is passed by reference. That keeps it in memory until after inlining.
fn parse_height(name: &&str) -> Result<u64, ParseIntError> {
    name.parse()
}

/// Highest end height in the five newest directories. The path is dropped after everything else.
#[inline(never)]
pub fn replica_cmds_end_height() -> Result<u64, Error> {
    let dir = format!("{}/data/{}", DIRS.root, REPLICA_CMDS);
    let dirs = fu::ls_dirs(&dir)?;
    let highest = {
        let heights: Vec<_> = dirs.into_iter().rev().take(5).map(|dir| end_height(&dir)).collect();
        heights.iter().flatten().copied().max().ok_or_else(|| anyhow!("no end heights found {heights:?}"))
    };
    drop(dir);
    highest
}

/// First height of the newest uncompressed file, from its name, plus its line count (0x595b520, matched in wave 22).
fn end_height(dir: &str) -> Result<u64, Error> {
    let date_dirs = fu::ls_dirs(dir)?;
    let Some(date_dir) = date_dirs.last() else {
        return Err(base::error!("no date_dirs {dir}"));
    };
    let Some(fln) = fu::ls_files(date_dir)?.into_iter().rev().find(|fln| !fu::is_lz4(fln)) else {
        return Err(base::error!("no non-zipped flns {date_dir}"));
    };
    let start = parse_height(file_name(&fln).as_ref().unwrap_or(&fln.as_str()))?;
    let lines = fu::line_count(&fln)?;
    Ok(start.sat_add(lines))
}

/// More messages, so that the formatting call stays shared.
#[inline(never)]
pub fn other_errors(a: &str, b: u64) -> [Error; 3] {
    [anyhow!("other {a}"), anyhow!("{b} others"), anyhow!("none")]
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);

fn main() {
    black_box(replica_cmds_end_height as *const ());
    black_box(other_errors as *const ());
    black_box([f0, f1, f2, f3, f4, f5, f6, f7, f8, f9]);
}
