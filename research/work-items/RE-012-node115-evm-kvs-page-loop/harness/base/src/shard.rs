use std::fmt;

/// Stand-in for the storage enum whose Display is 0x1696db0 (Exchange, Rpc, EvmState).
#[derive(Clone, Copy, Debug)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

impl fmt::Display for RocksDbShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exchange => "exchange",
            Self::Rpc => "rpc",
            Self::EvmState => "evm_state",
        })
    }
}

/// The database directory of a shard under a data directory (stand-in for the storage crate's path builder).
pub fn db_path(shard: RocksDbShard, dir: &str) -> String {
    format!("{dir}/{shard}")
}
