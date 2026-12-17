//! Model of node/src/startup.rs:364, the last applied height from replica_cmds (MIT).
//! last_applied_height is the modelled function (node 115 0x595b1a0). height_of stands in for the
//! mapper 0x595b520 (startup.rs:376) and other_errs only adds literal-branch anyhow! callers to the
//! same codegen unit, so anyhow::__private::format_err stays out of line as in node 115 (0x5966e00).
use anyhow::anyhow;

const REPLICA_CMDS: &str = "replica_cmds";

#[inline(never)]
pub fn height_of(dir: &str) -> anyhow::Result<u64> {
    let names = ext::list_dir(dir)?;
    let last = names.into_iter().next_back().ok_or_else(|| anyhow!("no date_dirs {}", dir))?;
    Ok(last.parse::<u64>()?)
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
