//! Argument values of `hl_node.rs`.
use base::{Address, Error};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy)]
pub struct VariantNotFound;

impl fmt::Display for VariantNotFound {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("VariantNotFound")
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl FromStr for Chain {
    type Err = VariantNotFound;
    fn from_str(s: &str) -> Result<Self, VariantNotFound> {
        match s {
            "Local" => Ok(Self::Local),
            "Sandbox" => Ok(Self::Sandbox),
            "Testnet" => Ok(Self::Testnet),
            "Mainnet" => Ok(Self::Mainnet),
            _ => Err(VariantNotFound),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ReplicaCmdsStyle {
    Actions,
    ActionsAndResponses,
    RecentActions,
}

impl FromStr for ReplicaCmdsStyle {
    type Err = VariantNotFound;
    fn from_str(s: &str) -> Result<Self, VariantNotFound> {
        match s {
            "actions" => Ok(Self::Actions),
            "actions-and-responses" => Ok(Self::ActionsAndResponses),
            "recent-actions" => Ok(Self::RecentActions),
            _ => Err(VariantNotFound),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct User(Address);

impl FromStr for User {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Ok(Self(Address::from_str(s).map_err(|_| Error::V179)?))
    }
}
