#![forbid(unsafe_code)]
use std::fmt;
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[repr(u8)]
pub enum Chain { Local = 0, Sandbox = 1, Testnet = 2, Mainnet = 3 }
impl fmt::Display for Chain {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.pad("Local"),
            Self::Sandbox => f.pad("Sandbox"),
            Self::Testnet => f.pad("Testnet"),
            Self::Mainnet => f.pad("Mainnet"),
        }
    }
}
