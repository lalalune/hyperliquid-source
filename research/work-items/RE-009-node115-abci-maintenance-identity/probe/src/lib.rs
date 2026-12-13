#![forbid(unsafe_code)]
use anyhow::Result;
use std::{fmt, hint::black_box};
pub struct Config<'a> {
    pub label: Option<&'a str>,
    pub flags: (u8, u8, u8, u8, u8, u8),
}
#[repr(C)]
pub struct Store {
    pub path: String,
    pub rest: std::collections::BTreeMap<String, String>,
}
#[inline(never)]
pub fn tar(store: &Store, day: chrono::NaiveDate) -> Result<Vec<String>> {
    black_box((store, day));
    Ok(Vec::new())
}
#[inline(never)]
pub fn prune(store: &Store, limit: usize) -> Result<()> {
    black_box((store, limit));
    Ok(())
}
#[inline(never)]
pub fn cleanup(store: &Store) -> Result<()> {
    black_box(store);
    Ok(())
}
#[inline(never)]
pub fn warn_cleanup(err: anyhow::Error) {
    eprintln!("{err}");
}
#[inline(never)]
#[track_caller]
pub fn warn(config: Config<'_>, args: fmt::Arguments<'_>) {
    black_box(config);
    eprintln!("{} {args}", std::panic::Location::caller());
}
pub fn init() -> String {
    std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
#[inline(never)]
pub fn now() -> chrono::NaiveDateTime {
    chrono::Utc::now().naive_utc()
}
#[inline(never)]
pub fn local(
    dt: &chrono::NaiveDateTime,
    offset: chrono::FixedOffset,
) -> Option<chrono::NaiveDateTime> {
    dt.checked_add_offset(offset)
}
#[inline(never)]
pub fn offset(d: chrono::NaiveDate, days: i32) -> Option<chrono::NaiveDate> {
    d.checked_add_signed(chrono::Duration::days(days.into()))
}

#[inline(never)]
pub fn consume(x: std::sync::Arc<Store>) {
    drop(x);
}
#[inline]
pub fn warn_config() -> Config<'static> {
    let mut cfg = Config {
        label: None,
        flags: (0, 0, 0, 0, 0, 0),
    };
    cfg.flags.0 = 1;
    cfg
}
