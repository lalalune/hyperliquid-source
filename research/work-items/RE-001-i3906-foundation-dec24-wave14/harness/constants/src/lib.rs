//! Stand-in for the chain type of the constants crate. MIT.
use std::fmt;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }
impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self { Chain::Local => "Local", Chain::Sandbox => "Sandbox", Chain::Testnet => "Testnet", Chain::Mainnet => "Mainnet" })
    }
}

/// Stand-in for the process settings at 0x64f06c0: a byte at +0x48 tells which program runs.
#[repr(C)]
pub struct Settings { rest: [u64; 9], pub program: u8 }
pub static SETTINGS: std::sync::LazyLock<Settings> = std::sync::LazyLock::new(|| std::hint::black_box(Settings { rest: [0; 9], program: 0 }));
