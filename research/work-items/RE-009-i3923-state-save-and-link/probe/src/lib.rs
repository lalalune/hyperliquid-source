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
pub fn periodic_fln_and_dir(height: u64) -> (String, String) {
    black_box(height);
    if black_box(false) {
        panic!("pfd");
    }
    (String::new(), String::new())
}

#[track_caller]
#[inline(never)]
pub fn ensure_dir_exists(dir: &str) -> anyhow::Result<()> {
    black_box((dir, Location::caller()));
    if black_box(false) {
        return Err(anyhow::anyhow!("ede"));
    }
    if black_box(false) {
        panic!("ede");
    }
    Ok(())
}

#[inline(never)]
pub fn link_file(src: &str, dst: &str) -> anyhow::Result<()> {
    black_box((src, dst));
    if black_box(false) {
        return Err(anyhow::anyhow!("lf"));
    }
    if black_box(false) {
        panic!("lf");
    }
    Ok(())
}
