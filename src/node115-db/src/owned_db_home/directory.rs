//! #115 owned_db_home.rs:21. Each distinct rendered path may have one live owner.

#[cfg(not(feature = "shared-arguments"))]
use super::singleton::Singleton;
#[cfg(feature = "shared-arguments")]
use node115_base::registration::Registration as Singleton;
use std::sync::Arc;
#[cfg(not(feature = "shared-arguments"))]
use std::sync::LazyLock;

pub struct OwnedDbDir {
    dir: String,
    _registration: Singleton,
}

impl OwnedDbDir {
    /// Hub construction and final directory release share the same Once.
    #[cfg_attr(not(feature = "shared-arguments"), inline(never))]
    pub fn initialize_build_mode() {
        // All Storage checks and the base argument accessor force
        // the same String at 0x64f01c0 in the integrated graph.
        #[cfg(feature = "shared-arguments")]
        let _ = node115_base::build_mode::cached_arguments();
        #[cfg(not(feature = "shared-arguments"))]
        let _ = &*BUILD_MODE;
    }

    /// Acquires process-local ownership without opening files or resolving aliases.
    ///
    /// # Panics
    /// The path contains "checkpoint" or another owner still holds the same spelling.
    #[inline(never)]
    pub fn new(dir: String) -> Arc<Self> {
        assert!(!dir.contains("checkpoint"), "OwnedDbDir invalid dir {dir}");
        // #115 0x1696370 registers the same joined key that 0x16967b2 releases.
        #[cfg(feature = "shared-arguments")]
        let registration = Singleton::strict("OwnedDbDir", &dir);
        #[cfg(not(feature = "shared-arguments"))]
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
        #[cfg(feature = "shared-arguments")]
        Self::initialize_build_mode();
        // The standalone EVM probe needs the Once access in this drop path
        // to reproduce Arc::drop_slow at 0x1697d00 (storage Wave 2).
        #[cfg(not(feature = "shared-arguments"))]
        let _ = &*BUILD_MODE;
    }
}

// RE-005-node115-build-mode-arg-selection. The value is discarded at this use.
#[cfg(not(feature = "shared-arguments"))]
static BUILD_MODE: LazyLock<String> =
    LazyLock::new(|| super::build_mode::build_mode(std::env::args()));
