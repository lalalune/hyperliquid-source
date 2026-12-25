//! Stand-in for the chain type of the constants crate. MIT.
use std::fmt;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }
impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self { Chain::Local => "Local", Chain::Sandbox => "Sandbox", Chain::Testnet => "Testnet", Chain::Mainnet => "Mainnet" })
    }
}
