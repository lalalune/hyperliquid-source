//! Compile-only boundaries for the two base calls reached by the writer.
#[inline(never)]
pub fn prepare(path: &str) -> anyhow::Result<()> {
    std::hint::black_box(path);
    Ok(())
}

#[inline(never)]
#[track_caller]
pub fn stage(bytes: &[u8], path: &str) -> anyhow::Result<()> {
    std::hint::black_box((bytes, path, std::panic::Location::caller()));
    Ok(())
}
#[path = "../RE-012-node115-ip-config-reader/boundary/src/lib.rs"]
mod boundary;
pub use boundary::{expand, is_file, LimitedDisplay};
