//! Model of node/src/startup.rs:364-384 (MIT). height_of is the modelled function here: the replica_cmds
//! mapper (node 115 0x595b520, startup.rs:376). last_applied_height (0x595b1a0, packet
//! RE-012-node115-replica-cmds-height) is its caller; other_errs only adds literal-branch anyhow! callers.
use anyhow::anyhow;

const REPLICA_CMDS: &str = "replica_cmds";

macro_rules! hl_err {
    ($($t:tt)*) => {
        anyhow::anyhow!("{}", crate::limited_display::LimitedDisplay(format_args!($($t)*)))
    };
}

#[inline(never)]
pub fn height_of(dir: &str) -> anyhow::Result<u64> {
    let date_dirs = ext::list_dir(dir)?;
    let Some(date_dir) = date_dirs.last() else {
        return Err(hl_err!("no date_dirs {}", dir));
    };
    let Some(fln) = ext::list_files(date_dir)?.into_iter().rev().find(|f| !f.ends_with(ext::LZ4_EXT)) else {
        return Err(hl_err!("no non-zipped flns {}", date_dir));
    };
    let name = std::path::Path::new(&fln).file_name().and_then(|n| n.to_str()).unwrap_or(&fln);
    let start: u64 = name.parse()?;
    let count = ext::line_count(&fln)?;
    Ok(start.saturating_add(count))
}

#[inline(never)]
pub fn last_applied_height() -> anyhow::Result<u64> {
    let dir = format!("{}/data/{}", global_constants::STATIC_CONFIG.cham_dir, REPLICA_CMDS);
    let dirs = ext::list_dir(&dir)?;
    let heights: Vec<anyhow::Result<u64>> = dirs.into_iter().rev().take(5).map(|d| height_of(&d)).collect();
    heights.iter().flatten().copied().max().ok_or_else(|| anyhow!("no end heights found {heights:?}"))
}

#[inline(never)]
pub fn other_errs(a: u64, b: &str) -> anyhow::Result<u64> {
    if a == 1 { return Err(anyhow!("bad a {a}")); }
    if a == 2 { return Err(anyhow!("bad b {b}")); }
    if a == 3 { return Err(anyhow!("bad ab {} {}", a, b)); }
    Ok(a)
}
