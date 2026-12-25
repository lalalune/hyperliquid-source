//! Error types whose Display the target inlines into 0x5bd7df0 but whose literals sit in another
//! crate's rodata (0x45xxxx / 0x44xxxx rather than this crate's 0x94xxxx).
#[derive(Debug, thiserror::Error)]
pub enum BlockDecodeError {
    #[error("failed to decode raw block {0}")]
    Decode(alloy_rlp::Error),
    #[error("transaction failed sender recovery")]
    Recovery,
}

#[derive(Debug, Default, thiserror::Error)]
#[error("both \"data\" and \"input\" are set and not equal. Please use \"input\" to pass transaction call data")]
#[non_exhaustive]
pub struct TransactionInputError;

#[derive(Debug, thiserror::Error)]
pub enum ConversionError {
    #[error("Failed to convert transaction into RPC response: {0}")]
    Conversion(String),
    #[error("{0}")]
    Other(String),
}
