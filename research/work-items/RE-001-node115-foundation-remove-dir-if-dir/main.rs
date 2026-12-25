//! RE-009, Linux #115. Compare the two checkpoint specializations of sleep_retry.
#![forbid(unsafe_code)]
use std::{fs, hint::black_box, thread};

#[derive(Clone, Copy, Debug)]
struct Duration(f64);

use anyhow::Result;
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use checkpoint_retries::{duration_from_seconds, is_dir, is_file};
use limited_display::LimitedDisplay;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn sleep_retry<T, F: FnMut() -> Result<T>>(
    mut op: F,
    name: &str,
    delays: Option<&[Duration]>,
) -> Result<T> {
    let mut last = match op() {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    let times = delays.unwrap_or(&[Duration(0.001), Duration(0.05), Duration(1.0)]);
    for &s in times {
        thread::sleep(duration_from_seconds(s.0));
        match op() {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(anyhow::Error::msg(format!(
        "sleep_retry retried {name} for sleep times {times:?} last err {last}"
    )))
}

#[inline(always)]
fn ensure(path: &str) -> Result<()> {
    let dir = std::path::Path::new(path)
        .parent()
        .and_then(std::path::Path::to_str)
        .unwrap_or(path);
    if !is_dir(dir) {
        fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

#[inline(never)]
fn copy_file(src: &str, dst: &str) -> Result<()> {
    if !is_file(src) {
        return Err(anyhow::Error::msg(format!(
            "{}",
            LimitedDisplay(format_args!("copy_file: source file {src} doesn't exist"))
        )));
    }
    ensure(dst)?;
    expose(
        || Ok(fs::copy(src, dst)?),
        "copy_file",
        Some(&[Duration(1.), Duration(5.), Duration(30.)]),
    )?;
    Ok(())
}

#[inline]
fn remove_dir(path: &str) -> Result<()> {
    sleep_retry(|| Ok(fs::remove_dir_all(path)?), "remove_dir", None)
}

/// node 115 0x1502770: remove a directory if it is one, ignoring the final error.
#[inline(never)]
pub fn remove_dir_if_dir(path: &str) {
    if is_dir(path) {
        let _ = remove_dir(path);
    }
}

// Preserve the generic function boundary and its dynamic delay argument.
fn expose<T, F: FnMut() -> Result<T>>(op: F, name: &str, t: Option<&[Duration]>) -> Result<T> {
    black_box(sleep_retry::<T, F> as fn(F, &str, Option<&[Duration]>) -> Result<T>)(op, name, t)
}

#[cfg(not(feature = "single"))]
mod prune {
    /// The other caller of the removal retry (node 115 0x1698c5e passes remove_dir with no delay override).
    #[inline(never)]
    pub fn prune(path: &str) -> anyhow::Result<()> {
        super::remove_dir(path)
    }
}

fn main() {
    #[cfg(not(feature = "single"))]
    let _ = prune::prune("x");
    let root = std::env::args().nth(1).unwrap_or_default();
    remove_dir_if_dir(&root);
    let _ = copy_file(&root, &root);
}
