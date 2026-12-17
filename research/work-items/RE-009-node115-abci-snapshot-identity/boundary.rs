#![forbid(unsafe_code)]
use std::hint::black_box;
#[inline(never)]
pub fn now() -> chrono::NaiveDateTime {
    chrono::Utc::now().naive_utc()
}
#[inline(never)]
pub fn periodic(height: u64) -> (String, String) {
    black_box(height);
    (String::new(), String::new())
}
#[inline(never)]
#[track_caller]
pub fn prepare(path: &str) -> anyhow::Result<()> {
    black_box((path, std::panic::Location::caller()));
    Ok(())
}
#[inline(never)]
pub fn link(from: &str, to: &str) -> anyhow::Result<()> {
    black_box((from, to));
    Ok(())
}
pub fn init() -> String {
    std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
