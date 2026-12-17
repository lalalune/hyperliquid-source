//! The node #115 startup height scan at 0x595b1a0 and 0x595b520.
use anyhow::{anyhow, Error};
use base::{dirs::DIRS, fu, sat::SatAdd};

const REPLICA_CMDS: &str = "replica_cmds";

/// The highest end height in the five newest replica command directories.
#[inline(never)]
pub fn replica_cmds_end_height() -> Result<u64, Error> {
    let dir = format!("{}/data/{}", DIRS.root, REPLICA_CMDS);
    let heights: Vec<_> = fu::ls_dirs(&dir)?.into_iter().rev().take(5).map(|dir| end_height(&dir)).collect();
    heights.iter().flatten().copied().max().ok_or_else(|| anyhow!("no end heights found {heights:?}"))
}

/// First height of the newest uncompressed file, from its name, plus its line count.
fn end_height(dir: &str) -> Result<u64, Error> {
    let date_dirs = fu::ls_dirs(dir)?;
    let Some(date_dir) = date_dirs.last() else {
        return Err(base::error!("no date_dirs {dir}"));
    };
    let Some(fln) = fu::ls_files(date_dir)?.into_iter().rev().find(|fln| !fu::is_lz4(fln)) else {
        return Err(base::error!("no non-zipped flns {date_dir}"));
    };
    let start: u64 = fu::file_name(&fln).parse()?;
    let lines = fu::line_count(&fln)?;
    Ok(start.sat_add(lines))
}

/// More messages, so that the formatting call stays shared.
#[inline(never)]
pub fn other_errors(a: &str, b: u64) -> [Error; 3] {
    [anyhow!("other {a}"), anyhow!("{b} others"), anyhow!("none")]
}

base::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
