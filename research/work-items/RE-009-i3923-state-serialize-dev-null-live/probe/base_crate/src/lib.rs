#![forbid(unsafe_code)]
use std::fmt;
use std::hint::black_box;
use std::panic::Location;

#[derive(Clone, Copy)]
pub struct NaiveDateTime {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

#[inline(never)]
pub fn current_wall_time() -> NaiveDateTime {
    if black_box(false) {
        panic!("time");
    }
    black_box(NaiveDateTime { a: 0, b: 0, c: 0 })
}

#[inline(never)]
pub fn log_formatted(args: fmt::Arguments<'_>) {
    black_box(args);
    if black_box(false) {
        panic!("log");
    }
}

#[inline(never)]
pub fn ensure_parent_dir(path: &str) -> anyhow::Result<()> {
    black_box(path);
    if black_box(false) {
        return Err(anyhow::anyhow!("ep"));
    }
    if black_box(false) {
        panic!("ep");
    }
    Ok(())
}

#[track_caller]
#[inline(never)]
pub fn atomic_write(bytes: &[u8], path: &str) -> anyhow::Result<()> {
    black_box((bytes, path, Location::caller()));
    if black_box(false) {
        return Err(anyhow::anyhow!("aw"));
    }
    if black_box(false) {
        panic!("aw");
    }
    Ok(())
}
