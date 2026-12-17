use crate::filler;
use std::sync::LazyLock;

/// Only the home directory at +0x18 and the 0x50-byte size are supported.
pub struct Config {
    pub first: String,
    pub home: String,
    pub third: String,
    pub last: u8,
}

pub static CONFIG: LazyLock<Config> = LazyLock::new(|| {
    let text: String = std::env::args().collect();
    Config { last: text.len() as u8, first: text.clone(), home: text.clone(), third: text }
});

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
