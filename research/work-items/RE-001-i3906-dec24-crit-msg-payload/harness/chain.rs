//! The chain enum and its Display (0x1778c60, matched elsewhere). Only the call boundary matters here.
use std::fmt;
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
impl fmt::Display for Chain {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Chain::Local => "Local",
            Chain::Sandbox => "Sandbox",
            Chain::Testnet => "Testnet",
            Chain::Mainnet => "Mainnet",
        })
    }
}
