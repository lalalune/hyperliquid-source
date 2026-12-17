#![forbid(unsafe_code)]
use std::fmt;
pub struct Config<'a> {
    pub label: Option<&'a str>,
    pub flags: (u8, u8, u8, u8, u8, u8),
}
#[inline(never)]
#[track_caller]
pub fn warn(config: Config<'_>, message: fmt::Arguments<'_>) {
    let site = std::panic::Location::caller();
    eprintln!("{site} {:?} {:?} {message}", config.label, config.flags);
}

#[inline(never)]
pub fn is_file(path: &str) -> bool {
    std::path::Path::new(path).is_file()
}
