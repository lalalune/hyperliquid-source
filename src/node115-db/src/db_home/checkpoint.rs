//! Node #115 formats an owned UTF-8 home even when it ends with a slash.
use std::{fmt, path::PathBuf};

/// The worker's literal directory name. Formatting does no filesystem IO.
/// In particular, the empty string would produce an absolute path.
pub struct CheckpointHome(pub String);

impl fmt::Display for CheckpointHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl CheckpointHome {
    pub fn base(&self) -> String {
        format!("{self}/checkpoint")
    }

    // 0x59ff960 returns the second formatted String in caller-owned storage.
    #[inline(never)]
    fn directory(&self, height: u64) -> String {
        format!("{}/{height}", self.base())
    }

    pub fn path(&self, height: u64) -> PathBuf {
        self.directory(height).into()
    }
}
