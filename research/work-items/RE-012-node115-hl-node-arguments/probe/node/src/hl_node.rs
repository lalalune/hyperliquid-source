//! Command line of the node, node/src/hl_node.rs.
use base::{args::ArgMatches, wallet::Wallet};
use std::str::FromStr;

#[derive(Clone, Copy)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl FromStr for Chain {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, ()> {
        match name {
            "Local" => Ok(Self::Local),
            "Sandbox" => Ok(Self::Sandbox),
            "Testnet" => Ok(Self::Testnet),
            "Mainnet" => Ok(Self::Mainnet),
            _ => Err(()),
        }
    }
}

/// Stand-in for the 16 commands, 0x78 bytes. The tag has 64 bits, so the command comes first in `Args`.
pub enum Command {
    A, B, C, D, E, F, G, H, I, J, K, L, M, N,
    O(u64),
    P([u64; 14]),
}

impl Command {
    /// Stand-in for 0x5654bf0.
    #[inline(never)]
    pub fn new((name, args): &(&str, Option<&ArgMatches>)) -> Option<Self> {
        let args = (*args)?;
        match *name {
            "run" => Some(Self::A),
            "key" => args.value_of("address").map(|a| Self::P([a.len() as u64; 14])),
            _ => None,
        }
    }
}

/// 0x98 bytes.
pub struct Args {
    pub command: Command,
    pub chain: Chain,
    pub key: Option<String>,
}

/// 0x564cce0.
#[inline(never)]
pub fn args(matches: &ArgMatches) -> Args {
    let chain = matches.value_of("chain").unwrap().parse().unwrap();
    let key = matches.value_of("key").map(|key| key.to_string());
    let command = Command::new(&matches.subcommand()).unwrap();
    Args { command, chain, key }
}

/// 0x564a410.
#[inline(never)]
pub fn wallet(key: Option<String>) -> Wallet {
    Wallet::new(key.expect("no wallet key provided").parse().expect("could not parse wallet key"))
        .expect("invalid wallet key")
}

/// Allocates another element size, which keeps the shared allocation code general in this unit.
#[inline(never)]
pub fn others(words: &[u64]) -> Vec<u64> {
    words.to_vec()
}
