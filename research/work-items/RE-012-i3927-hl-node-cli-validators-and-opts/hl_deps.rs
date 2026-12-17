//! Clean-room external-crate boundary types for `node/src/hl_node.rs` CLI parsing
//! and validator closures against Linux x86-64 node #115.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

#[repr(C)]
pub struct Subcommand {
    pub name: String,
    pub matches: ArgMatches,
}

#[repr(C)]
pub struct ArgMatches {
    pub _pad: [u64; 9],
    pub subcommand: Option<Box<Subcommand>>,
}

#[derive(Debug)]
pub struct VariantNotFound;

impl fmt::Display for VariantNotFound {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Matching variant not found")
    }
}

#[derive(Copy, Clone, Debug)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl FromStr for Chain {
    type Err = VariantNotFound;

    #[inline(always)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Local" => Ok(Self::Local),
            "Sandbox" => Ok(Self::Sandbox),
            "Testnet" => Ok(Self::Testnet),
            "Mainnet" => Ok(Self::Mainnet),
            _ => Err(VariantNotFound),
        }
    }
}

#[derive(Debug)]
pub struct NodeIpParseError;

impl fmt::Display for NodeIpParseError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeIpParseError")
    }
}

pub struct NodeIp(pub Ipv4Addr);

impl FromStr for NodeIp {
    type Err = NodeIpParseError;

    #[inline(always)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<Ipv4Addr>()
            .map(NodeIp)
            .map_err(|_| NodeIpParseError)
    }
}

#[derive(Copy, Clone, Debug)]
pub enum ReplicaCmdsStyle {
    Actions,
    ActionsAndResponses,
    RecentActions,
}

impl FromStr for ReplicaCmdsStyle {
    type Err = VariantNotFound;

    #[inline(always)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "actions" => Ok(Self::Actions),
            "actions-and-responses" => Ok(Self::ActionsAndResponses),
            "recent-actions" => Ok(Self::RecentActions),
            _ => Err(VariantNotFound),
        }
    }
}

/// Safe thin-pointer vtable error matching `anyhow::Error`'s 8-byte non-null
/// ABI (`mov rax, [rdi]; call [rax]` on drop).
pub struct ErrVtable {
    pub drop_fn: fn(&mut ErrInner),
}

pub struct ErrInner {
    pub vtable: &'static ErrVtable,
}

pub struct AnyhowErr(pub &'static mut ErrInner);

impl Drop for AnyhowErr {
    #[inline(always)]
    fn drop(&mut self) {
        (self.0.vtable.drop_fn)(self.0);
    }
}

pub struct Address(pub [u8; 20]);

impl FromStr for Address {
    type Err = AnyhowErr;

    #[inline(never)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if std::hint::black_box(false) {
            panic!("{s}");
        }
        std::hint::black_box(Ok(Address([0u8; 20])))
    }
}

#[inline(never)]
pub fn fmt_core_error(e: *const u8, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if std::hint::black_box(false) {
        panic!("fmt");
    }
    if std::hint::black_box(false) {
        return Err(fmt::Error);
    }
    std::hint::black_box((e, f));
    Ok(())
}
