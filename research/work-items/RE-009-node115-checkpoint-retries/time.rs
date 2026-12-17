#[allow(dead_code)]
#[path = "../../../src/node115-base/src/cadence.rs"]
mod cadence;
pub use cadence::duration_from_seconds;
#[inline(never)]
pub fn is_file(path: &str) -> bool {
    std::path::Path::new(path).is_file()
}
#[inline(never)]
pub fn is_dir(path: &str) -> bool {
    std::path::Path::new(path).is_dir()
}
