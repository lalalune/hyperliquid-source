//! Clean-room probe for 115 0x5bd8670..0x5bd887f: Display of the z_forks/reth-rpc-eth-types
//! transaction pool error (14 variants, thiserror). Messages, variant order, field offsets and
//! formatter callees decoded from 115 (see offline.log). The transparent inner error is a stand-in
//! crate whose Display 115 reaches through the GOT slot 0x64ec258 (= 0x5bd8880).
#[derive(Debug, thiserror::Error)]
pub enum RpcPoolError {
    #[error("already known")]
    AlreadyKnown,
    #[error("invalid sender")]
    InvalidSender,
    #[error("transaction underpriced")]
    Underpriced,
    #[error("txpool is full")]
    TxPoolOverflow,
    #[error("replacement transaction underpriced")]
    ReplaceUnderpriced,
    #[error("exceeds block gas limit")]
    ExceedsGasLimit,
    #[error("exceeds max transaction gas limit")]
    ExceedsMaxTxGasLimit,
    #[error("tx fee ({max_tx_fee_wei} wei) exceeds the configured cap ({tx_fee_cap_wei} wei)")]
    ExceedsFeeCap { max_tx_fee_wei: u128, tx_fee_cap_wei: u128 },
    #[error("negative value")]
    NegativeValue,
    #[error("oversized data: transaction size {size}, limit {limit}")]
    OversizedData { size: usize, limit: usize },
    #[error("max initcode size exceeded")]
    ExceedsMaxInitCodeSize,
    #[error(transparent)]
    Invalid(#[from] inner::InvalidTx),
    #[error("address already reserved")]
    AddressAlreadyReserved,
    #[error(transparent)]
    Other(Box<dyn std::error::Error + Send + Sync>),
}
