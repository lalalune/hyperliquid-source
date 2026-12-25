//! Retention of the EVM state checkpoints.
use anyhow::Result;
use base::{build_mode::arguments, limited::LimitedDisplay};
use db::db_home::{scan, DbHome};

#[inline(always)]
fn timestamp() -> impl std::fmt::Display {
    base::clock::utc_now().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

/// 0x38c51f0
pub fn prune(home: &DbHome, keep: usize) -> Result<()> {
    let mut rows = scan(home)?;
    base::u::order(&mut rows);
    let paths: Vec<_> = rows.into_iter().skip(keep).map(|x| x.0).collect();
    if paths.is_empty() {
        return Ok(());
    }
    print!(
        "{} WARN >>> {} @@ {}\n\n",
        timestamp(),
        arguments(),
        LimitedDisplay(format_args!(
            "pruning old evm state checkpoints: n_keep={}, first={:?}, last={:?}",
            keep,
            paths.first(),
            paths.last()
        ))
    );
    for path in paths {
        if base::fu::is_dir(&path) {
            let _ = base::fu::remove_dir(&path);
        }
    }
    Ok(())
}
