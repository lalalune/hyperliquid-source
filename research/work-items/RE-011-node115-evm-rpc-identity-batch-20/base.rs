#![allow(dead_code, unreachable_code)]
use std::{collections::{BTreeMap, HashMap}, hint::black_box, sync::atomic::AtomicPtr};
#[macro_export]
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; $crate::opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
macro_rules! clean { ($t:ident) => { impl<T> Drop for $t<T> { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box(self); } } }; }
/// 0x1e0 bytes, 16-byte option tag as niche.
pub struct Request<T = ()>(Option<u128>, [u128; 28], [T; 0]);
clean!(Request);
/// 0xc0 bytes.
pub struct Account<T = ()>([u64; 24], [T; 0]);
clean!(Account);
#[derive(Clone, Copy)]
pub struct Seed(u64);
impl std::hash::BuildHasher for Seed { type Hasher = std::hash::DefaultHasher; fn build_hasher(&self) -> Self::Hasher { Default::default() } }
pub type Overrides = HashMap<[u8; 20], Account, Seed>;


/// `bytes::Bytes` layout: vtable, pointer, length, shared data.
pub struct Vtable { pub other: [fn(); 4], pub drop: fn(&mut AtomicPtr<()>, *const u8, usize) }
#[repr(C)]
pub struct Bytes { vtable: &'static Vtable, ptr: *const u8, len: usize, data: AtomicPtr<()> }
unsafe impl Send for Bytes {}
impl Bytes { #[inline] pub fn is_empty(&self) -> bool { self.len == 0 } }
impl Drop for Bytes { #[inline] fn drop(&mut self) { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }
pub struct Log { pub address: [u8; 20], pub topics: Vec<[u8; 32]>, pub data: Bytes }
pub enum OutOfGasError { Basic, MemoryLimit, Memory, Precompile, InvalidOperand, ReentrancySentry }
pub enum HaltReason {
    OutOfGas(OutOfGasError), OpcodeNotFound, InvalidFEOpcode, InvalidJump, NotActivated, StackUnderflow, StackOverflow,
    OutOfOffset, CreateCollision, PrecompileError, PrecompileErrorWithContext(String), NonceOverflow,
    CreateContractSizeLimit, CreateContractStartingWithEF, CreateInitCodeSizeLimit, OverflowPayment,
    StateChangeDuringStaticCall, CallNotAllowedInsideStatic, OutOfFunds, CallTooDeep,
}
pub enum SuccessReason { Stop, Return, SelfDestruct }
pub enum Output { Call(Bytes), Create(Bytes, Option<[u8; 20]>) }
impl Output { pub fn into_data(self) -> Bytes { match self { Output::Call(d) => d, Output::Create(d, _) => d } } }
pub struct ResultGas { spent: u64, state_gas: u64, refunded: u64, floor: u64 }
impl ResultGas {
    #[inline]
    pub const fn total(&self) -> u64 { self.spent }
    #[inline]
    pub const fn inner_refunded(&self) -> u64 { self.refunded }
    #[inline]
    pub const fn floor(&self) -> u64 { self.floor }
    #[inline]
    pub const fn tx_gas_used(&self) -> u64 {
        let total = self.total();
        let net = total.saturating_sub(self.inner_refunded());
        max(net, self.floor())
    }
}
pub enum ExecutionResult {
    Success { reason: SuccessReason, gas: ResultGas, logs: Vec<Log>, output: Output },
    Revert { gas: ResultGas, logs: Vec<Log>, output: Bytes },
    Halt { reason: HaltReason, gas: ResultGas, logs: Vec<Log> },
}
/// 0x90 bytes.
pub struct Touched<T = ()>([u64; 18], [T; 0]);
clean!(Touched);
pub type EvmState = HashMap<[u8; 20], Touched, Seed>;
pub struct ResultAndState { pub result: ExecutionResult, pub state: EvmState }
/// 0x138 bytes; only the optional map owns memory.
#[repr(C)]
pub struct BlockOverrides { a: [u64; 24], hashes: Option<BTreeMap<u64, [u8; 32]>>, b: [u64; 11] }

pub enum Invalid {
    NonceTooLow { tx: u64, state: u64 }, NonceTooHigh, NonceMaxValue, InsufficientFundsForTransfer, MaxInitCodeSizeExceeded,
    InsufficientFunds { cost: [u64; 4], balance: [u64; 4] }, GasRequiredExceedsAllowance { gas_limit: u64 },
    GasUintOverflow, GasTooLow, GasTooHigh, GasLimitTooHigh, TxTypeNotSupported, TipAboveFeeCap, TipVeryHigh,
    FeeCapVeryHigh, FeeCapTooLow, SenderNoEoa, BasicOutOfGas(u64), MemoryOutOfGas(u64), MemoryLimitOutOfGas,
    PrecompileOutOfGas(u64), InvalidOperandOutOfGas(u64), Revert(RevertError), EvmHalt(HaltReason), InvalidChainId,
    OldLegacyChainId, AccessListNotSupported, MaxFeePerBlobGasNotSupported, BlobVersionedHashesNotSupported,
    BlobFeeCapTooLow, BlobHashVersionMismatch, BlobTransactionMissingBlobHashes, TooManyBlobs { have: usize },
    BlobTransactionIsCreate, AuthorizationListNotSupported, AuthorizationListInvalidFields,
    PriorityFeeBelowMinimum { minimum: u128 }, Other(Box<dyn Send + Sync>),
}
/// Return data of a revert; empty data is dropped here.
pub struct RevertError { output: Option<Bytes> }
impl RevertError { pub fn new(output: Bytes) -> Self { if output.is_empty() { Self { output: None } } else { Self { output: Some(output) } } } }
impl Invalid {
    #[inline(always)] pub fn halt(reason: HaltReason, gas: u64) -> Self {
        match reason { HaltReason::OutOfGas(e) => Self::out_of_gas(e, gas), HaltReason::NonceOverflow => Self::NonceMaxValue, e => Self::EvmHalt(e) }
    }
    #[inline(always)] pub fn out_of_gas(reason: OutOfGasError, gas: u64) -> Self {
        match reason {
            OutOfGasError::Basic | OutOfGasError::ReentrancySentry => Self::BasicOutOfGas(gas),
            OutOfGasError::Memory => Self::MemoryOutOfGas(gas),
            OutOfGasError::MemoryLimit => Self::MemoryLimitOutOfGas,
            OutOfGasError::Precompile => Self::PrecompileOutOfGas(gas),
            OutOfGasError::InvalidOperand => Self::InvalidOperandOutOfGas(gas),
        }
    }
}
/// 0x60 bytes, one-byte tag.
pub enum Api {
    V0, V1(u8), V2, V3, V4(std::cell::Cell<u8>), V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, Invalid(Invalid), V16, V17, V18, V19, V20,
    V21(String), V22, V23, V24, V25, V26, V27(String), V28, V29(String), V30(String), V31(u64, String), V32, V33, CallMany { bundle: usize, tx: usize, error: [u64; 8] }, V35, V36(Box<dyn Send>),
}
/// Output of a successful call; a revert or halt becomes an error.
#[inline]
pub fn ensure_success(result: ExecutionResult) -> Result<Bytes, Api> {
    match result {
        ExecutionResult::Success { output, .. } => Ok(output.into_data()),
        ExecutionResult::Revert { output, .. } => Err(Api::Invalid(Invalid::Revert(RevertError::new(output)))),
        ExecutionResult::Halt { reason, gas, .. } => Err(Api::Invalid(Invalid::halt(reason, gas.tx_gas_used()))),
    }
}
pub enum Nested { First(u64), Second(u64, u64, u64) }
pub enum Detail { Nested(Nested), Opaque(anyhow::Error), Text(String), Other(String) }
pub enum Error { Api(Api), MissingRequestIp, RateLimited, Detail(Detail) }
impl From<anyhow::Error> for Error { fn from(e: anyhow::Error) -> Self { Error::Detail(Detail::Opaque(e)) } }

/// 0x38 bytes, tags 0..=2.
pub enum Reply { A([u64; 6]), B([u64; 6]), C }
impl From<Error> for Reply { #[inline(never)] fn from(e: Error) -> Self { black_box(&e); opaque!(); black_box(Reply::C) } }
impl From<Api> for Reply { #[inline(never)] fn from(e: Api) -> Self { black_box(&e); opaque!(); black_box(Reply::C) } }
#[inline(never)]
pub fn seconds(t: f64) -> std::time::Duration { std::time::Duration::from_secs_f64(t) }

/// Exit that is only known never to be taken after inlining.
#[inline]
pub fn early<T>() -> Option<T> { None }

/// 40 bytes, one-byte tag.
pub enum BlockId { Hash([u8; 32], bool), Number(u64, u64), Latest }
#[inline(always)]
pub const fn max(a: u64, b: u64) -> u64 { if a > b { a } else { b } }
impl From<Invalid> for Api { fn from(e: Invalid) -> Self { Self::Invalid(e) } }
impl Api {
     pub fn from_revert(output: Bytes) -> Self { Invalid::Revert(RevertError::new(output)).into() }
     pub fn from_evm_halt(reason: HaltReason, gas: u64) -> Self { Invalid::halt(reason, gas).into() }
}
impl ExecutionResult {
    pub const fn gas(&self) -> &ResultGas { match self { Self::Success { gas, .. } | Self::Revert { gas, .. } | Self::Halt { gas, .. } => gas } }
    pub const fn tx_gas_used(&self) -> u64 { self.gas().tx_gas_used() }
    pub const fn is_halt(&self) -> bool { matches!(self, Self::Halt { .. }) }
}
