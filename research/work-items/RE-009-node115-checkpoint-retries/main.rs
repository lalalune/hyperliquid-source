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

#[inline(never)]
fn remove_dir(path: &str) -> Result<()> {
    expose(|| Ok(fs::remove_dir_all(path)?), "remove_dir", None)
}

// Preserve the generic function boundary and its dynamic delay argument.
fn expose<T, F: FnMut() -> Result<T>>(op: F, name: &str, t: Option<&[Duration]>) -> Result<T> {
    black_box(sleep_retry::<T, F> as fn(F, &str, Option<&[Duration]>) -> Result<T>)(op, name, t)
}

#[cfg(feature = "exercise")]
fn main() {
    use std::path::Path;
    let root = std::env::args().nth(1).unwrap();
    fs::create_dir(&root).unwrap();
    let src = format!("{root}/lt_hashes.json");
    let dst = format!("{root}/mirror/lt_hashes.json");
    let absent = copy_file(&src, &dst).unwrap_err();
    assert_eq!(
        absent.to_string(),
        format!("copy_file: source file {src} doesn't exist")
    );
    assert!(!Path::new(&dst).exists());
    fs::write(&src, b"[]").unwrap();
    copy_file(&src, &dst).unwrap();
    assert_eq!(fs::read(&dst).unwrap(), b"[]");
    let long = format!("{root}/{}", "a".repeat(200));
    let nested = format!("{long}/{}", "b".repeat(200));
    fs::create_dir_all(&nested).unwrap();
    fs::write(format!("{nested}/child"), b"x").unwrap();
    remove_dir(&nested).unwrap();
    assert!(!Path::new(&nested).exists());
    remove_dir(&format!("{root}/mirror")).unwrap();
    assert!(!Path::new(&dst).exists());
    let no_retry = expose(
        || Ok(fs::copy(src.as_str(), dst.as_str())?),
        "copy_file",
        Some(&[]),
    );
    assert!(
        no_retry
            .unwrap_err()
            .to_string()
            .starts_with("sleep_retry retried copy_file for sleep times [] last err ")
    );
    let error = remove_dir(&dst).unwrap_err().to_string();
    assert!(error.starts_with(
        "sleep_retry retried remove_dir for sleep times [Duration(0.001), Duration(0.05), Duration(1.0)] last err "
    ));
    println!("copy, short and long removal, exhausted removal with default schedule passed");
    for stop in 1..=5 {
        let mut n = 0;
        let r = sleep_retry(
            || {
                n += 1;
                if n == stop {
                    Ok(17u64)
                } else {
                    Err(anyhow::anyhow!("failure {n}"))
                }
            },
            "copy_file",
            Some(&[Duration(0.); 3]),
        );
        assert_eq!(n, stop.min(4));
        if stop <= 4 {
            assert_eq!(r.unwrap(), 17)
        } else {
            assert_eq!(
                r.unwrap_err().to_string(),
                "sleep_retry retried copy_file for sleep times [Duration(0.0), Duration(0.0), Duration(0.0)] last err failure 4"
            );
        }
    }
    let e = sleep_retry(
        || Err::<(), _>(anyhow::anyhow!("absent")),
        "remove_dir",
        Some(&[]),
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "sleep_retry retried remove_dir for sleep times [] last err absent"
    );
    assert_eq!(
        format!(
            "{:?}",
            [Duration(0.001), Duration(0.05), Duration(1.)].as_slice()
        ),
        "[Duration(0.001), Duration(0.05), Duration(1.0)]"
    );
    println!("copy retry stop points 1..4, fourth error, empty override and duration list passed");
    black_box(ensure as fn(&str) -> Result<()>);
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments) -> anyhow::Error);
}

#[cfg(not(feature = "exercise"))]
fn main() {
    black_box(remove_dir as fn(&str) -> Result<()>);
    black_box(copy_file as fn(&str, &str) -> Result<()>);
    black_box(ensure as fn(&str) -> Result<()>);
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments) -> anyhow::Error);
}
