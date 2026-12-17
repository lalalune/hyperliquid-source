use std::{fs, path::Path};

// 0x1500a60 (directory) and 0x1500d20 (file). Even a successful
// existence check doesn't commit the type. Replacements are visible.
#[inline(never)]
pub(super) fn matches_kind<const DIRECTORY: bool>(path: &Path, initialize: &impl Fn()) -> bool {
    if !path.exists() {
        return false;
    }
    match fs::metadata(path) {
        Ok(info) if DIRECTORY => info.is_dir(),
        Ok(info) => info.is_file(),
        Err(_error) => {
            // The second lookup's error stays live across the Once check.
            initialize();
            false
        }
    }
}
