//! Layout model of the RPC error of `z_forks/reth-rpc-eth-types` in node #115. Variant order and
//! payload places: RE-008-node115-foundation-eth-api-error-display and
//! RE-008-node115-foundation-rpc-invalid-tx-error-display.
use alloy_evm::{rpc::{CallFeesError, EthTxEnvError}, revm::context::result::HaltReason};
use alloy_rpc_types_eth::request::TransactionInputError;
use revm::primitives::{Address, Bytes, B256, U256};
use std::{error::Error, time::Duration};

pub struct BlockId(pub [u64; 5]);
pub enum BlockDecodeError {
    Decode([u64; 3]),
    Recovery,
}
pub enum SignError {
    CouldNotSign,
    NoAccount,
    InvalidTypedData,
    InvalidTransactionRequest,
    NoChainId,
}
pub enum ConversionError {
    Conversion(String),
    Other(String),
}
pub enum InvalidTransaction {
    NonceTooLow { tx: u64, state: u64 },
    NonceTooHigh,
    NonceMaxValue,
    InsufficientFundsForTransfer,
    MaxInitCodeSizeExceeded,
    InsufficientFunds { cost: U256, balance: U256 },
    GasRequiredExceedsAllowance { gas_limit: u64 },
    GasUintOverflow,
    GasTooLow,
    GasTooHigh,
    GasLimitTooHigh,
    TxTypeNotSupported,
    TipAboveFeeCap,
    TipVeryHigh,
    FeeCapVeryHigh,
    FeeCapTooLow,
    SenderNoEoa,
    BasicOutOfGas(u64),
    MemoryOutOfGas(u64),
    MemoryLimitOutOfGas,
    PrecompileOutOfGas(u64),
    InvalidOperandOutOfGas(u64),
    Revert(Option<Bytes>),
    EvmHalt(HaltReason),
    InvalidChainId,
    OldLegacyChainId,
    AccessListNotSupported,
    MaxFeePerBlobGasNotSupported,
    BlobVersionedHashesNotSupported,
    BlobFeeCapTooLow,
    BlobHashVersionMismatch,
    BlobTransactionMissingBlobHashes,
    TooManyBlobs { have: usize },
    BlobTransactionIsCreate,
    AuthorizationListNotSupported,
    AuthorizationListInvalidFields,
    PriorityFeeBelowMinimum { minimum_priority_fee: u128 },
    Other(Box<dyn Error + Send + Sync>),
}
pub enum PoolError {
    AlreadyKnown,
    Invalid(InvalidTransaction),
    Other(Box<dyn Error + Send + Sync>),
}
pub enum EthApiError {
    EmptyRawTransactionData,
    FailedToDecodeSignedTransaction,
    InvalidTransactionSignature,
    PoolError(PoolError),
    HeaderNotFound(BlockId),
    HeaderRangeNotFound(BlockId, BlockId),
    PrunedHistoryUnavailable,
    ReceiptsNotFound(BlockId),
    UnknownBlockOrTxIndex,
    InvalidBlockRange,
    RequestBeyondHead { requested: u64, head: u64 },
    ExceedsMaxProofWindow,
    PrevrandaoNotSet,
    ExcessBlobGasNotSet,
    ConflictingFeeFieldsInRequest,
    InvalidTransaction(InvalidTransaction),
    BlockDecode(BlockDecodeError),
    BothStateAndStateDiffInOverride(Address),
    Signing(SignError),
    TransactionNotFound,
    Unsupported(&'static str),
    InvalidParams(String),
    InvalidTracerConfig,
    InvalidRewardPercentiles,
    InternalBlockingTaskError,
    InternalEthError,
    ExecutionTimedOut(Duration),
    InternalJsTracerError(String),
    TransactionInputError(TransactionInputError),
    EvmCustom(String),
    InvalidBytecode(String),
    TransactionConversionError(ConversionError),
    TransactionConfirmationTimeout { hash: B256, duration: Duration },
    BatchTxRecvError(std::sync::mpsc::RecvError),
    CallManyError { bundle_index: usize, tx_index: usize, error: [u64; 8] },
    BlockAccessListNotAvailable,
    Other(Box<dyn Error + Send + Sync>),
}
impl From<EthTxEnvError> for EthApiError {
    fn from(e: EthTxEnvError) -> Self {
        match e {
            EthTxEnvError::CallFees(CallFeesError::TipVeryHigh) => Self::InvalidTransaction(InvalidTransaction::TipVeryHigh),
            EthTxEnvError::CallFees(CallFeesError::TipAboveFeeCap) => Self::InvalidTransaction(InvalidTransaction::TipAboveFeeCap),
            EthTxEnvError::CallFees(CallFeesError::FeeCapTooLow) => Self::InvalidTransaction(InvalidTransaction::FeeCapTooLow),
            EthTxEnvError::CallFees(CallFeesError::ConflictingFeeFieldsInRequest) => Self::ConflictingFeeFieldsInRequest,
            EthTxEnvError::CallFees(CallFeesError::BlobTransactionMissingBlobHashes) => {
                Self::InvalidTransaction(InvalidTransaction::BlobTransactionMissingBlobHashes)
            }
            EthTxEnvError::Input(e) => Self::TransactionInputError(e),
        }
    }
}
