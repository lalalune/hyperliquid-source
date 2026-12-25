//! Result and error types of a simulated call, as far as the retry of node 115 uses them. MIT.
#![allow(dead_code)]
use std::{collections::HashMap, hint::black_box, sync::atomic::AtomicPtr};

/// Stands in for a body that is not modelled.
#[macro_export]
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; $crate::opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = std::hint::black_box($a[($n * 3) % 8] ^ $n);
        if std::hint::black_box($a[$n % 8] == $n) { std::hint::black_box(&mut $a); }
    )* };
}

/// `bytes::Bytes` layout: vtable, pointer, length, shared data.
pub struct Vtable { pub other: [fn(); 4], pub drop: fn(&mut AtomicPtr<()>, *const u8, usize) }
#[repr(C)]
pub struct Bytes { vtable: &'static Vtable, ptr: *const u8, len: usize, data: AtomicPtr<()> }
impl Bytes { #[inline] pub fn is_empty(&self) -> bool { self.len == 0 } }
impl Drop for Bytes { #[inline] fn drop(&mut self) { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }

/// 0x50 bytes.
pub struct Log { pub topics: Vec<[u8; 32]>, pub data: Bytes, pub address: [u8; 20] }
pub enum OutOfGasError { Basic, MemoryLimit, Memory, Precompile, InvalidOperand, ReentrancySentry }
/// Variant order as in revm-context-interface 41.0.0. Discriminant 0 is out of gas, 10 owns a string, 11 is the nonce overflow.
pub enum HaltReason {
    OutOfGas(OutOfGasError), OpcodeNotFound, InvalidFEOpcode, InvalidJump, NotActivated, StackUnderflow, StackOverflow,
    OutOfOffset, CreateCollision, PrecompileError, PrecompileErrorWithContext(String), NonceOverflow, CreateContractSizeLimit,
}
pub enum SuccessReason { Stop, Return, SelfDestruct }
pub enum Output { Call(Bytes), Create(Bytes, Option<[u8; 20]>) }
pub struct ResultGas { spent: u64, state_gas: u64, refunded: u64, floor: u64 }
/// 0x78 bytes.
pub enum ExecutionResult {
    Success { reason: SuccessReason, gas: ResultGas, logs: Vec<Log>, output: Output },
    Revert { gas: ResultGas, logs: Vec<Log>, output: Bytes },
    Halt { reason: HaltReason, gas: ResultGas, logs: Vec<Log> },
}

/// A touched account, 0x90 bytes. Its release is modelled only as an out-of-line call that may unwind.
pub struct Touched<T = ()>([u64; 18], [T; 0]);
impl<T> Drop for Touched<T> { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box(self); } }
#[derive(Clone, Copy)]
pub struct Seed(u64);
impl std::hash::BuildHasher for Seed { type Hasher = std::hash::DefaultHasher; fn build_hasher(&self) -> Self::Hasher { Default::default() } }
/// 0xa0 bytes.
pub struct ResultAndState { pub result: ExecutionResult, pub state: HashMap<[u8; 20], Touched, Seed> }

/// Reasons for which a transaction is refused. Only the variants that the retry writes are observed; the others fix size and tags.
pub enum Invalid {
    T0([u128; 4]), T1, NonceMaxValue, T3, T4, T5([u64; 8]), T6(u64), T7, T8, T9, T10, T11, T12, T13, T14, T15, T16,
    BasicOutOfGas(u64), MemoryOutOfGas(u64), MemoryLimitOutOfGas(u64), PrecompileOutOfGas(u64), InvalidOperandOutOfGas(u64),
    Revert(RevertError), EvmHalt(HaltReason), Other(Box<dyn Send + Sync>),
}
/// Return data of a revert. Empty data is dropped here.
pub struct RevertError { output: Option<Bytes> }
impl RevertError {
    pub fn new(output: Bytes) -> Self { if output.is_empty() { Self { output: None } } else { Self { output: Some(output) } } }
}
impl Invalid {
    pub fn halt(reason: HaltReason, gas: u64) -> Self {
        match reason {
            HaltReason::OutOfGas(kind) => Self::out_of_gas(kind, gas),
            HaltReason::NonceOverflow => Self::NonceMaxValue,
            other => Self::EvmHalt(other),
        }
    }
    pub fn out_of_gas(kind: OutOfGasError, gas: u64) -> Self {
        match kind {
            OutOfGasError::Basic | OutOfGasError::ReentrancySentry => Self::BasicOutOfGas(gas),
            OutOfGasError::Memory => Self::MemoryOutOfGas(gas),
            OutOfGasError::MemoryLimit => Self::MemoryLimitOutOfGas(gas),
            OutOfGasError::Precompile => Self::PrecompileOutOfGas(gas),
            OutOfGasError::InvalidOperand => Self::InvalidOperandOutOfGas(gas),
        }
    }
}
/// The error of a call, 0x60 bytes with a one-byte tag. Tag 15 holds a refusal.
pub enum Api {
    V0, V1(u8), V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, Invalid(Invalid), V16([u128; 5]), V17(String),
}
impl From<Invalid> for Api { fn from(e: Invalid) -> Self { Self::Invalid(e) } }

const _: () = assert!(
    size_of::<Bytes>() == 0x20 && size_of::<Log>() == 0x50 && size_of::<ExecutionResult>() == 0x78 && size_of::<Invalid>() == 0x50
        && size_of::<Api>() == 0x60 && size_of::<ResultAndState>() == 0xa0 && size_of::<Result<ResultAndState, Api>>() == 0xa0
);
