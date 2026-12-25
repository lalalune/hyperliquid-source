// MIT. Build-only users of public Rust 1.95 sysroot paths.
use std::ffi::NulError;
use std::fmt::{Display, Formatter};
use std::fs::DirBuilder;
use std::hint::black_box;
use std::path::Path;

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
fn directory(builder: &DirBuilder, path: &Path) -> std::io::Result<()> {
    builder.create(path)
}

#[inline(never)]
fn string_ref(value: &&String, out: &mut Formatter<'_>) -> std::fmt::Result {
    Display::fmt(value, out)
}

fn main() {
    black_box(std::fs::metadata::<&Path> as fn(_) -> _);
    black_box(std::fs::symlink_metadata::<&Path> as fn(_) -> _);
    black_box(std::fs::Metadata::is_dir as fn(_) -> _);
    black_box(std::fs::Metadata::is_file as fn(_) -> _);
    black_box(directory as fn(&DirBuilder, &Path) -> std::io::Result<()>);
    black_box(<NulError as Display>::fmt as fn(&NulError, &mut Formatter<'_>) -> _);
    black_box(string_ref as fn(&&String, &mut Formatter<'_>) -> _);
}
