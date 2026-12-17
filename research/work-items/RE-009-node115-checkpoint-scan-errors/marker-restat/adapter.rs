#[path = "../../../../src/node115-checkpoint-discovery/src/predicate.rs"]
mod predicate;
#[path = "../../../../src/node115-db/src/owned_db_home/build_mode.rs"]
mod build_mode;
use std::{path::Path, sync::LazyLock};
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));

fn initialize() {
    let _ = &*BUILD_MODE;
}
pub fn directory(path: &Path) -> bool {
    predicate::matches_kind::<true>(path, &initialize)
}
pub fn regular(path: &Path) -> bool {
    predicate::matches_kind::<false>(path, &initialize)
}
