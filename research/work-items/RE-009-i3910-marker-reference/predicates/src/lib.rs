#![forbid(unsafe_code)]
// Keep the historical modules intact, including the unresolved word and mv callers.
#[path = "../../../RE-009-i3910-storage-dec24-shell-files/harness/base/build_mode.rs"]
pub mod build_mode;
#[path = "../../../RE-009-i3910-storage-dec24-shell-files/harness/base/fu.rs"]
pub mod fu;
#[path = "../../../RE-009-i3910-storage-dec24-shell-files/harness/base/limited.rs"]
pub mod limited;
#[path = "../../../RE-009-i3910-storage-dec24-shell-files/harness/base/shell.rs"]
pub mod shell;
#[path = "../../../RE-009-i3910-storage-dec24-shell-files/harness/base/static_config.rs"]
pub mod static_config;
#[path = "../../../RE-009-i3910-storage-dec24-shell-files/harness/base/word.rs"]
pub mod word;

#[path = "../../../RE-009-node115-checkpoint-home-selection/markers.rs"]
mod home;
pub use home::{is_dir, is_file};

#[inline(always)]
pub fn ensure_directory(dir: &str) -> anyhow::Result<()> {
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

#[path = "../../../RE-009-i3910-copy-file/overlay/sleep_retry.rs"]
pub mod retry;

#[inline(never)]
pub fn remove_dir_if_dir(path: &str) {
    if is_dir(path) {
        let _ = retry::sleep_retry(|| Ok(std::fs::remove_dir_all(path)?), "remove_dir", None);
    }
}
