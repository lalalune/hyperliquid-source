use base::fu;
use rocksdb::{checkpoint::Checkpoint, DB};

#[inline(never)]
pub fn create_checkpoint(db: &DB, dir: &str) -> anyhow::Result<()> {
    let checkpoint = Checkpoint::new(db)?;
    if fu::is_dir(dir) {
        let _ = fu::remove_dir(dir);
    }
    checkpoint.create_checkpoint(dir)?;
    Ok(())
}
