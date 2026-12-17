use clap::{ArgMatches, ParseError, StructOpt, StructOptInternal};
use node::hl_node::Command;

#[derive(Clone, Copy, Debug)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl std::str::FromStr for Chain {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Chain, ParseError> {
        Ok(match s {
            "Local" => Chain::Local,
            "Sandbox" => Chain::Sandbox,
            "Testnet" => Chain::Testnet,
            "Mainnet" => Chain::Mainnet,
            _ => return Err(ParseError::VariantNotFound),
        })
    }
}

pub struct Args {
    pub chain: Chain,
    pub key: Option<String>,
    pub command: Command,
}

impl StructOpt for Args {
    fn from_clap(matches: &ArgMatches) -> Self {
        Args {
            chain: matches.value_of("chain").map(|s| ::std::str::FromStr::from_str(s).unwrap()).unwrap(),
            key: matches.value_of("key").map(|s| ::std::str::FromStr::from_str(s).unwrap()),
            command: <Command as StructOptInternal>::from_subcommand(matches.subcommand()).unwrap(),
        }
    }
}

