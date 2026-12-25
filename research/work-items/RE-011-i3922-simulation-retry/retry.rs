//! RE-011 #3922. Static model of the simulation retry and its cleanup.
#![allow(dead_code)]
use revm_context::{
    primitives::{Bytes, Log},
    result::{ExecutionResult, HaltReason, OutOfGasError, ResultAndState},
    state::{Account, EvmState},
    BlockEnv, CfgEnv, TxEnv,
};
use std::{hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Environment {
    cfg: CfgEnv,
    block: BlockEnv,
}

// Only variants constructed by this code have a known role. The outer error
// has a byte tag at +0 and its transaction payload begins at +16.
#[repr(u8)]
pub enum Api {
    Other([u128; 5]) = 0,
    Transaction(Rejected) = 15,
}
#[repr(u64, align(16))]
pub enum Rejected {
    NonceOverflow(u64) = 2,
    Basic(u64) = 17,
    Memory(u64),
    MemoryLimit(u64),
    Precompile(u64),
    InvalidOperand(u64),
    Revert(Option<Bytes>),
    Halt(HaltReason),
}

const _: () = {
    assert!(size_of::<Api>() == 96 && align_of::<Api>() == 16);
    assert!(size_of::<TxEnv>() == 288 && size_of::<Environment>() == 336);
    assert!(std::mem::offset_of!(TxEnv, gas_limit) == 216);
    assert!(size_of::<ExecutionResult>() == 120);
    assert!(size_of::<ResultAndState>() == 160);
    assert!(size_of::<Result<ResultAndState, Api>>() == 160);
    assert!(size_of::<Log>() == 80);
    assert!(size_of::<(revm_context::primitives::Address, Account)>() == 168);
};

// Opaque execution boundary. These two borrowed argument types stand only
// for pointer slots. The object is never linked to a handler or executed.
pub struct Context(u64);
pub struct Database(u64);
extern "Rust" {
    fn simulate(
        ctx: &mut Context,
        db: &mut Database,
        env: Environment,
        tx: TxEnv,
    ) -> Result<ResultAndState, Api>;
}

#[inline(never)]
fn run(
    ctx: &mut Context,
    db: &mut Database,
    env: Environment,
    tx: TxEnv,
) -> Result<ResultAndState, Api> {
    // SAFETY: the declared Rust ABI requires ownership of env/tx and a valid
    // Result. No implementation of this declaration is linked by the probe.
    unsafe { simulate(ctx, db, env, tx) }
}

#[inline(always)]
fn halt(reason: HaltReason, gas: u64) -> Rejected {
    match reason {
        HaltReason::OutOfGas(why) => match why {
            OutOfGasError::Basic | OutOfGasError::ReentrancySentry => Rejected::Basic(gas),
            OutOfGasError::MemoryLimit => Rejected::MemoryLimit(gas),
            OutOfGasError::Memory => Rejected::Memory(gas),
            OutOfGasError::Precompile => Rejected::Precompile(gas),
            OutOfGasError::InvalidOperand => Rejected::InvalidOperand(gas),
        },
        HaltReason::NonceOverflow => Rejected::NonceOverflow(gas),
        other => Rejected::Halt(other),
    }
}

#[inline(always)]
fn revert(output: Bytes) -> Rejected {
    Rejected::Revert(if output.is_empty() {
        None
    } else {
        Some(output)
    })
}

#[inline(never)]
fn retry(
    ctx: &mut Context,
    allowance: u64,
    env: Environment,
    mut tx: TxEnv,
    db: &mut Database,
) -> Api {
    let gas = tx.gas_limit;
    tx.gas_limit = allowance;
    let attempt = match run(ctx, db, env, tx) {
        Ok(value) => value,
        Err(error) => return error,
    };
    match attempt.result {
        ExecutionResult::Success { .. } => Api::Transaction(Rejected::Basic(gas)),
        ExecutionResult::Revert { output, .. } => Api::Transaction(revert(output)),
        ExecutionResult::Halt { reason, .. } => Api::Transaction(halt(reason, gas)),
    }
}

pub fn diagnose(
    ctx: &mut Context,
    gas: u64,
    env: Environment,
    tx: TxEnv,
    db: &mut Database,
) -> Api {
    retry(ctx, gas, env, tx, db)
}

// Preserve out-of-line destructors for separate inspection.
#[inline(never)]
pub fn retain() {
    black_box(drop_in_place::<Account> as unsafe fn(_));
    black_box(drop_in_place::<Log> as unsafe fn(_));
    black_box(drop_in_place::<Vec<Log>> as unsafe fn(_));
    black_box(drop_in_place::<EvmState> as unsafe fn(_));
    black_box(drop_in_place::<ExecutionResult> as unsafe fn(_));
}
