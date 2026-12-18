//! Static line-count comparison. Nothing invokes file_n_lines.
#![forbid(unsafe_code)]
use anyhow::Result;
use restore_words::Prepared;
use std::hint::black_box;
#[cfg(not(cache))]
use std::sync::LazyLock;
use wrapper::read_output;

#[cfg(cache)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
#[allow(dead_code)]
mod build_mode;

// Baseline models size, alignment and Once dispatch only.
#[cfg(not(cache))]
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

#[inline(never)]
pub fn file_n_lines(input: &str) -> Result<u64> {
    let path = input;
    if path.ends_with(".lz4") {
        #[cfg(cache)]
        let _ = build_mode::cached_arguments();
        #[cfg(not(cache))]
        let _ = LazyLock::force(&ARGUMENTS);
    }
    #[cfg(not(temporary))]
    let words = ["wc", "-l", path];
    #[cfg(not(temporary))]
    let output = read_output(Prepared::from_words(&words)?)?;
    #[cfg(temporary)]
    let output = read_output(Prepared::from_words(&["wc", "-l", path])?)?;
    let field = output.split_whitespace().next()
        .ok_or_else(|| anyhow::anyhow!("file_n_lines empty wc output {path}"))?;
    Ok(field.parse()?)
}

// Keep formatting shared to prevent constant-argument specialization.
pub fn secondary(path: &str) -> anyhow::Error {
    anyhow::anyhow!("file error {path}")
}

fn main() {
    black_box(secondary as *const ());
    black_box(file_n_lines as *const ());
}
