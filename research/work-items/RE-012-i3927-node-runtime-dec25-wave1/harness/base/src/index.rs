use crate::Error;

/// The chain a node belongs to; only the two last ones have published artifacts.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl Chain {
    #[inline]
    pub fn is_public(self) -> bool {
        matches!(self, Chain::Testnet | Chain::Mainnet)
    }
}

/// Stand-in for 0x15880c0, which asks for the active index below a published directory.
#[inline(never)]
pub fn active_index(chain: Chain, dir: &str) -> Result<u64, Error> {
    crate::work(dir.as_ptr());
    Ok(std::fs::read_to_string(format!("{dir}/active {chain:?}"))?.parse()?)
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
