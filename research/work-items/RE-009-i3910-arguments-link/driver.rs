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

#[cfg(jem)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(publish)]
#[unsafe(no_mangle)]
pub fn shell_redirect(text: &str) -> Result<String, String> {
    node115_db::db_home::publish::discard_wrapped(text)
}

#[cfg(construct)]
#[unsafe(no_mangle)]
pub fn acquire_owned(dir: String) -> std::sync::Arc<OwnedDbDir> {
    OwnedDbDir::new(dir)
}
