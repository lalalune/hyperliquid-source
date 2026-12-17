#![forbid(unsafe_code)]
use std::hint::black_box;
#[inline(never)]
pub fn now() -> chrono::NaiveDateTime {
    chrono::Utc::now().naive_utc()
}
#[inline(never)]
pub fn prepare(path: &str) -> anyhow::Result<()> {
    black_box(path);
    Ok(())
}
#[inline(never)]
#[track_caller]
pub fn write(data: &[u8], path: &str) -> anyhow::Result<()> {
    black_box((data, path, std::panic::Location::caller()));
    Ok(())
}
pub fn init() -> String {
    std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
