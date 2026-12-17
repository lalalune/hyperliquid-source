// Comparison boundary only. The driver retains a pointer, never calling this operation.
use std::panic::Location;
use std::path::Path;

#[inline(never)]
pub fn ensure(path: &str, site: &'static Location<'static>) -> anyhow::Result<()> {
    let path = Path::new(path);
    if path.is_file() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, []).map_err(|e| anyhow::anyhow!("{site}: {e}"))
}
