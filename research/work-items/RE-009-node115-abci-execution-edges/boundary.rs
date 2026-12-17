#![forbid(unsafe_code)]
// Out-of-line stand-in only. No filesystem access.
use std::hint::black_box;
#[inline(never)]
#[track_caller]
pub fn touch(path: &str) -> anyhow::Result<()> {
    black_box((path, std::panic::Location::caller()));
    Ok(())
}
