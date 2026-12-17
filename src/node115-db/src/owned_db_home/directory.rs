//! #115 owned_db_home.rs:21. Each distinct rendered path may have one live owner.

use super::singleton::Singleton;
use std::sync::{Arc, LazyLock};

pub struct OwnedDbDir {
    dir: String,
    _registration: Singleton,
}

impl OwnedDbDir {
    /// Hub construction and final directory release share the same Once.
    #[inline(never)]
    pub fn initialize_build_mode() {
        let _ = &*BUILD_MODE;
    }

    /// Acquires process-local ownership without opening files or resolving aliases.
    ///
    /// # Panics
    /// The path contains "checkpoint" or another owner still holds the same spelling.
    #[inline(never)]
    pub fn new(dir: String) -> Arc<Self> {
        assert!(!dir.contains("checkpoint"), "OwnedDbDir invalid dir {dir}");
        let registration = Singleton::new("OwnedDbDir", &dir);
        Arc::new(Self {
            dir,
            _registration: registration,
        })
    }

    pub fn path(&self) -> &str {
        &self.dir
    }
}

impl Drop for OwnedDbDir {
    fn drop(&mut self) {
        // 0x169678c checks the shared build-mode Once before dropping the fields.
        let _ = &*BUILD_MODE;
    }
}

// RE-005-node115-build-mode-arg-selection. The value is discarded at this use.
static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| super::build_mode::build_mode(std::env::args()));
