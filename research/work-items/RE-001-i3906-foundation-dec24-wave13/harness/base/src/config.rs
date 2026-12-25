//! Stand-in for the settings read at start-up: only the three channel fields matter.
use std::sync::LazyLock;
#[repr(C)]
pub struct Config {
    pub first: [u64; 20],
    pub mainnet: Option<String>,
    pub testnet: Option<String>,
    pub sandbox: Option<String>,
    pub last: [u64; 27],
}
pub static CONFIG: LazyLock<Config> = LazyLock::new(read);
#[inline(never)]
fn read() -> Config { std::hint::black_box(None).unwrap() }
