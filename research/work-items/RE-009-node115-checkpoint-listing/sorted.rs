#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/numeric_paths.rs"]
mod paths;
pub use paths::numeric_paths;

// Export the two ordinary stable sorts from the upstream crate so
// the downstream collectors can reuse their generic implementations.
pub fn sort_paths(paths: &mut [String], entries: &mut [(String, bool)]) {
    paths.sort();
    entries.sort();
}
