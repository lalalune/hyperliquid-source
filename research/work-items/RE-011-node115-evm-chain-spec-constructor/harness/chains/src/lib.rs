//! Layout model of `Chain`, after alloy-chains (MIT OR Apache-2.0). The name lookup (slot 0x64df740 -> 0x141eda0) is a stand-in, but it
//! has a body in the crate of its caller: LLVM then sees that it does not unwind, and the node has no cleanup for it.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedChain {
    Mainnet = 1,
    Sepolia = 11_155_111,
    Hyperliquid = 999,
}

#[inline(never)]
pub fn named_chain_from_id(id: u64) -> Option<NamedChain> {
    match id {
        1 => Some(NamedChain::Mainnet),
        999 => Some(NamedChain::Hyperliquid),
        11_155_111 => Some(NamedChain::Sepolia),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainKind {
    Named(NamedChain),
    Id(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain(pub ChainKind);

impl Default for Chain {
    fn default() -> Self {
        Chain(ChainKind::Named(NamedChain::Mainnet))
    }
}

impl Chain {
    pub fn from_id(id: u64) -> Self {
        match named_chain_from_id(id) {
            Some(named) => Chain(ChainKind::Named(named)),
            None => Chain(ChainKind::Id(id)),
        }
    }
}
