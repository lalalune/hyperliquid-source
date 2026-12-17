//! The line check that the watcher repeats, and the file reader that it uses.
use std::{panic::Location, sync::LazyLock};
unsafe extern "Rust" {
    fn opaque_name() -> String;
    fn opaque_count(path: &str, at: &Location) -> anyhow::Result<u64>;
    fn opaque_read(path: &str, at: &Location) -> anyhow::Result<String>;
}
/// Stand-in for the lazy value whose initializer is 0x1568de0.
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| unsafe { opaque_name() });

#[cfg(reader)]
#[track_caller]
pub fn read_file_to_string(path: &str) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path).map_err(|error| anyhow::anyhow!("read_file_to_string {path}: {error}"))?;
    Ok(text.trim().to_owned())
}
/// Stand-in for the function above, which is compared in the `reader` variant.
#[cfg(not(reader))]
#[track_caller]
#[inline(never)]
pub fn read_file_to_string(path: &str) -> anyhow::Result<String> {
    unsafe { opaque_read(path, Location::caller()) }
}
/// Stand-in for 0x1500e50, which is not matched.
#[track_caller]
#[inline(never)]
pub fn file_n_lines(path: &str) -> anyhow::Result<u64> {
    unsafe { opaque_count(path, Location::caller()) }
}
#[inline(never)]
pub fn check_lines(path: &str) {
    LazyLock::force(&ARGUMENTS);
    let Ok(_) = file_n_lines(path) else { return };
    match read_file_to_string(&std::fmt::format(format_args!("{path}.tolerance"))) {
        Ok(text) => {
            let _ = text.trim();
        }
        Err(_) => {}
    }
}
/// Another user of `trim`.
#[inline(never)]
pub fn trims(a: &str, b: &String) -> (usize, usize) {
    (a.trim().len(), b.trim().len())
}
/// Another caller of the two helpers.
#[inline(never)]
pub fn two(a: &str, b: &str) -> anyhow::Result<(u64, String)> {
    Ok((file_n_lines(a)?, read_file_to_string(b)?))
}
/// Another function of the module. It joins the arguments of a command that are not blank.
#[inline(never)]
pub fn joined(args: &[&str]) -> String {
    args.iter().copied().filter(|a| !a.trim().is_empty()).collect::<Vec<_>>().join(" ")
}
