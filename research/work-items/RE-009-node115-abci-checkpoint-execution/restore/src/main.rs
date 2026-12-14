#![forbid(unsafe_code)]
//! Compile-only probe for the one-pointer success/error ABI of the #115 restore wrapper.
//! The loader stands in for the opaque decoder. The entry point never opens a file.
use std::path::Path;
#[inline(never)]
#[track_caller]
fn load(path: &Path) -> anyhow::Result<Box<Vec<u8>>> {
    use anyhow::Context;
    let caller = std::panic::Location::caller();
    let bytes = std::fs::read(path).with_context(|| format!("{caller} {}", path.display()))?;
    Ok(Box::new(bytes))
}
#[inline(never)]
pub fn restored(path: &Path) -> Box<Vec<u8>> {
    load(path).unwrap()
}
fn main() {
    std::hint::black_box(load as fn(&Path) -> anyhow::Result<Box<Vec<u8>>>);
    std::hint::black_box(restored as fn(&Path) -> Box<Vec<u8>>);
}
