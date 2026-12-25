#![forbid(unsafe_code)]
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

impl RocksDbShard {
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Exchange => "Exchange",
            Self::Rpc => "Rpc",
            Self::EvmState => "EvmState",
        }
    }
}

impl fmt::Display for RocksDbShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exchange => f.pad(Self::Exchange.dir_name()),
            Self::Rpc => f.pad(Self::Rpc.dir_name()),
            Self::EvmState => f.pad(Self::EvmState.dir_name()),
        }
    }
}
