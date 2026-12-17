//! `Chain` as compiled into node #115: formatter `0x1778c60`, serde names in this crate's rodata.
use std::fmt;

use node115_chain_name_codec::ChainName;

/// The strings `enum Chain` and `Local`..`Mainnet` at `0x4820ca..0x48214d` share the
/// `global_constants` rodata block, which places the enum and its serde derive in this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "node-json", derive(serde::Deserialize))]
#[repr(u8)]
pub enum Chain {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

impl fmt::Display for Chain {
    /// Four-arm jump table at `0x4820f4`; every arm calls `Formatter::pad`.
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

impl From<ChainName> for Chain {
    fn from(name: ChainName) -> Self {
        match name {
            ChainName::Local => Self::Local,
            ChainName::Sandbox => Self::Sandbox,
            ChainName::Testnet => Self::Testnet,
            ChainName::Mainnet => Self::Mainnet,
        }
    }
}

/// Displays the codec crate's chain name through [`Chain`]'s formatter.
pub struct ChainDisplay(pub ChainName);

impl fmt::Display for ChainDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&Chain::from(self.0), f)
    }
}
