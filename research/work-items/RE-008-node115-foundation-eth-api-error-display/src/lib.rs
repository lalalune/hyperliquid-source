//! Clean-room probe for target 0x5bd7df0..0x5bd84d3: Display of the z_forks/reth-rpc-eth-types
//! EthApiError (37 variants, thiserror). Messages, variant order, field offsets and formatter
//! callees are decoded from the target (offline.log). BlockId, Address, B256 and the boxed RPC
//! error trait are stand-ins with the observed size and alignment only.
use std::fmt;
use std::time::Duration;

/// Stand-in for alloy-eips BlockId: 40 bytes, align 8.
#[derive(Clone, Copy)]
pub struct BlockId(pub [u64; 5]);
impl fmt::Debug for BlockId {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_tuple("BlockId").field(&self.0).finish()
    }
}

/// Stand-in for alloy-primitives Address: 20 bytes, align 1.
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);
impl fmt::Debug for Address {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for b in &self.0 { write!(f, "{b:02x}")?; }
        Ok(())
    }
}

/// Stand-in for alloy-primitives B256: 32 bytes, align 1.
#[derive(Debug, Clone, Copy)]
pub struct B256(pub [u8; 32]);
impl fmt::Display for B256 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for b in &self.0 { write!(f, "{b:02x}")?; }
        Ok(())
    }
}

/// Stand-in for the RPC error trait object (Display is vtable slot +0x20 after Debug).
pub trait ToRpcError: std::error::Error + Send + Sync + 'static {
    fn to_rpc_error(&self) -> i32;
}

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("could not sign")]
    CouldNotSign,
    #[error("unknown account")]
    NoAccount,
    #[error("given typed data is not valid")]
    InvalidTypedData,
    #[error("invalid transaction request")]
    InvalidTransactionRequest,
    #[error("no chainid")]
    NoChainId,
}

#[derive(Debug, thiserror::Error)]
pub enum EthApiError {
    #[error("empty transaction data")]
    EmptyRawTransactionData,
    #[error("failed to decode signed transaction")]
    FailedToDecodeSignedTransaction,
    #[error("invalid transaction signature")]
    InvalidTransactionSignature,
    #[error(transparent)]
    PoolError(inner::RpcPoolError),
    #[error("header not found")]
    HeaderNotFound(BlockId),
    #[error("header range not found, start block {0:?}, end block {1:?}")]
    HeaderRangeNotFound(BlockId, BlockId),
    #[error("pruned history unavailable")]
    PrunedHistoryUnavailable,
    #[error("receipts not found")]
    ReceiptsNotFound(BlockId),
    #[error("unknown block or tx index")]
    UnknownBlockOrTxIndex,
    #[error("invalid block range")]
    InvalidBlockRange,
    #[error("request beyond head block: requested {requested}, head {head}")]
    RequestBeyondHead { requested: u64, head: u64 },
    #[error("distance to target block exceeds maximum proof window")]
    ExceedsMaxProofWindow,
    #[error("prevrandao not in the EVM's environment after merge")]
    PrevrandaoNotSet,
    #[error("excess blob gas missing in the EVM's environment after Cancun")]
    ExcessBlobGasNotSet,
    #[error("both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified")]
    ConflictingFeeFieldsInRequest,
    #[error(transparent)]
    InvalidTransaction(#[from] inner::RpcInvalidTransactionError),
    #[error(transparent)]
    BlockDecode(#[from] ext::BlockDecodeError),
    #[error("account {0:?} has both 'state' and 'stateDiff'")]
    BothStateAndStateDiffInOverride(Address),
    #[error(transparent)]
    Signing(#[from] SignError),
    #[error("transaction not found")]
    TransactionNotFound,
    #[error("unsupported")]
    Unsupported(&'static str),
    #[error("{0}")]
    InvalidParams(String),
    #[error("invalid tracer config")]
    InvalidTracerConfig,
    #[error("invalid reward percentiles")]
    InvalidRewardPercentiles,
    #[error("internal blocking task error")]
    InternalBlockingTaskError,
    #[error("internal eth error")]
    InternalEthError,
    #[error("execution aborted (timeout = {0:?})")]
    ExecutionTimedOut(Duration),
    #[error("{0}")]
    InternalJsTracerError(String),
    #[error(transparent)]
    TransactionInputError(#[from] ext::TransactionInputError),
    #[error("Revm error: {0}")]
    EvmCustom(String),
    #[error("Invalid bytecode: {0}")]
    InvalidBytecode(String),
    #[error(transparent)]
    TransactionConversionError(#[from] ext::ConversionError),
    #[error("Transaction {hash} was added to the mempool but wasn't confirmed within {duration:?}.")]
    TransactionConfirmationTimeout { hash: B256, duration: Duration },
    #[error("Batch transaction sender channel closed")]
    BatchTxRecvError(std::sync::mpsc::RecvError),
    #[error("call_many error in bundle {bundle_index} and transaction {tx_index}: {}", error.message())]
    CallManyError { bundle_index: usize, tx_index: usize, error: jsonrpsee_types::ErrorObject<'static> },
    #[error("Block access list not available for pre-Amsterdam blocks")]
    BlockAccessListNotAvailable,
    #[error("{0}")]
    Other(Box<dyn ToRpcError>),
}
