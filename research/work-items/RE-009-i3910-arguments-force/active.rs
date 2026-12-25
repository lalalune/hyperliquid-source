//! Typed link experiment. No call of any export is needed.
use node115_base::build_mode::cached_arguments;
use node115_checkpoint_discovery::{self as discovery, Candidate, ScanError};
#[cfg(not(shared))]
use node115_db::owned_db_home::OwnedDbDir;
use std::path::Path;

#[unsafe(no_mangle)]
pub fn read_base() -> &'static str {
    cached_arguments()
}

#[unsafe(no_mangle)]
pub fn force_owned() {
    #[cfg(not(shared))]
    OwnedDbDir::initialize_build_mode();
    #[cfg(shared)]
    let _ = cached_arguments();
}

#[unsafe(no_mangle)]
pub fn scan(directory: &Path) -> Result<Vec<Candidate>, ScanError> {
    #[cfg(standalone)]
    return discovery::scan(directory);
    #[cfg(any(owner, integrated))]
    return discovery::scan_with_mode(directory, OwnedDbDir::initialize_build_mode);
    #[cfg(shared)]
    return discovery::scan_with_mode(directory, force_owned);
}


#[cfg(not(shared))]
#[unsafe(no_mangle)]
pub fn release_directory(dir: OwnedDbDir) {
    drop(dir);
}

#[cfg(integrated)]
#[unsafe(no_mangle)]
pub fn release_arc(dir: std::sync::Arc<OwnedDbDir>) {
    drop(dir);
}
