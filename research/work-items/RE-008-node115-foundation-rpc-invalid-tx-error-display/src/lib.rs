//! Clean-room probe for target 0x5bd8880..0x5bd8e66: Display of the z_forks/reth-rpc-eth-types
//! transaction validation error (38 variants, thiserror), the transparent payload of the pool error
//! whose Display is 0x5bd8670. Messages, variant order, field offsets and formatter callees decoded
//! from the target (see offline.log). U256 and HaltReason are stand-ins with the observed placement.
use std::fmt;

#[derive(Debug, Clone, Copy)]
pub struct U256(pub [u64; 4]);
impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:x}{:016x}{:016x}{:016x}", self.0[3], self.0[2], self.0[1], self.0[0])
    }
}

#[derive(Debug)]
pub enum HaltReason {
    OutOfGas(u64),
    Other(String),
}
impl fmt::Display for HaltReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            HaltReason::OutOfGas(g) => write!(f, "out of gas {g}"),
            HaltReason::Other(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RpcInvalidTransactionError {
    #[error("nonce too low: next nonce {state}, tx nonce {tx}")]
    NonceTooLow { tx: u64, state: u64 },
    #[error("nonce too high")]
    NonceMaxValue,
    #[error("nonce has max value")]
    TxNonceMaxValue,
    #[error("insufficient funds for transfer")]
    InsufficientFundsForTransfer,
    #[error("max initcode size exceeded")]
    MaxInitCodeSizeExceeded,
    #[error("insufficient funds for gas * price + value: have {balance} want {cost}")]
    InsufficientFunds { cost: U256, balance: U256 },
    #[error("gas required exceeds allowance ({gas_limit})")]
    GasRequiredExceedsAllowance { gas_limit: u64 },
    #[error("gas uint64 overflow")]
    GasUintOverflow,
    #[error("intrinsic gas too low")]
    GasTooLow,
    #[error("intrinsic gas too high")]
    GasTooHigh,
    #[error("gas limit too high")]
    GasLimitTooHigh,
    #[error("transaction type not supported")]
    TxTypeNotSupported,
    #[error("max priority fee per gas higher than max fee per gas")]
    TipAboveFeeCap,
    #[error("max priority fee per gas higher than 2^256-1")]
    TipVeryHigh,
    #[error("max fee per gas higher than 2^256-1")]
    FeeCapVeryHigh,
    #[error("max fee per gas less than block base fee")]
    FeeCapTooLow,
    #[error("sender is not an EOA")]
    SenderNoEOA,
    #[error("out of gas: gas required exceeds: {0}")]
    BasicOutOfGas(u64),
    #[error("out of gas: gas exhausted during memory expansion: {0}")]
    MemoryOutOfGas(u64),
    #[error("out of memory: memory limit exceeded during memory expansion")]
    MemoryLimitOutOfGas,
    #[error("out of gas: gas exhausted during precompiled contract execution: {0}")]
    PrecompileOutOfGas(u64),
    #[error("out of gas: invalid operand to an opcode: {0}")]
    InvalidOperandOutOfGas(u64),
    #[error(transparent)]
    Revert(revert::RevertError),
    #[error("EVM error: {0}")]
    EvmHalt(HaltReason),
    #[error("invalid chain ID")]
    InvalidChainId,
    #[error("transactions before Spurious Dragon should not have a chain ID")]
    OldLegacyChainId,
    #[error("transactions before Berlin should not have access list")]
    AccessListNotSupported,
    #[error("max_fee_per_blob_gas is not supported for blocks before the Cancun hardfork")]
    MaxFeePerBlobGasNotSupported,
    #[error("blob_versioned_hashes is not supported for blocks before the Cancun hardfork")]
    BlobVersionedHashesNotSupported,
    #[error("max fee per blob gas less than block blob gas fee")]
    BlobFeeCapTooLow,
    #[error("blob hash version mismatch")]
    BlobHashVersionMismatch,
    #[error("blob transaction missing blob hashes")]
    BlobTransactionMissingBlobHashes,
    #[error("blob transaction exceeds max blobs per block; got {have}")]
    TooManyBlobs { have: usize },
    #[error("blob transaction is a create transaction")]
    BlobTransactionIsCreate,
    #[error("EIP-7702 authorization list not supported")]
    AuthorizationListNotSupported,
    #[error("EIP-7702 authorization list has invalid fields")]
    AuthorizationListInvalidFields,
    #[error("transaction priority fee below minimum required priority fee {minimum_priority_fee}")]
    PriorityFeeBelowMinimum { minimum_priority_fee: u128 },
    #[error("{0}")]
    Other(Box<dyn std::error::Error + Send + Sync>),
}
