//! Shared executable name of the node #115 base crate: `LazyLock` 0x64f0190, initializer 0x15689d0. The conversion is that of
//! RE-009-node115-abci-program-label (probe.rs), which matches the initializer alone.
use std::{fs::File, path::Path, sync::LazyLock};
mod convert {
    use super::Path;
    #[inline]
    pub fn get(p: &Path) -> String { p.file_name().and_then(|s| s.to_str()).map_or_else(String::new, str::to_owned) }
}
static PROGRAM: LazyLock<String> = LazyLock::new(|| {
    let Ok(path) = std::env::current_exe() else { return String::new(); };
    convert::get(&path)
});
/// Not generic: compiled once here and imported by ThinLTO, so every user reads the same cell.
pub fn program() -> &'static str { PROGRAM.as_str() }

// Other users of the I/O error drop 0x1569f30 in the same crate. What they do is a stand-in. The boxed error names the drop in its
// table, so the drop keeps its pointer argument.
#[inline(never)]
pub fn text(path: &Path) -> String { std::fs::read_to_string(path).unwrap_or_default() }
#[inline(never)]
pub fn remove(path: &Path) { let _ = std::fs::remove_file(path); }
#[inline(never)]
pub fn length(path: &Path) -> u64 { std::fs::metadata(path).map_or(0, |m| m.len()) }
#[inline(never)]
pub fn open(path: &Path) -> Result<File, Box<dyn std::error::Error + Send + Sync>> { Ok(File::open(path)?) }
pub fn keep() { std::hint::black_box([text as *const (), remove as *const (), length as *const (), open as *const ()]); }
