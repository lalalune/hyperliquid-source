//! The gas-limit retry of node 115, 0x2a05ac0. MIT.
#![forbid(unsafe_code)]
use base::*;
use std::hint::black_box;

pub struct Database([u64; 8]);
pub struct Options([u64; 2]);
/// 0x150 bytes.
pub struct Env([u64; 42]);
/// 0x120 bytes with the gas limit at 0xd8.
#[repr(C)]
pub struct Tx { head: [u64; 27], gas_limit: u64, tail: [u64; 8] }

/// Boundary for the simulation at 0x2962aa0.
#[inline(never)]
fn simulate(db: &Database, options: &Options, env: Env, tx: Tx) -> Result<ResultAndState, Api> {
    black_box((db, options, &env, &tx));
    opaque!();
    if black_box(false) { panic!() }
    Err(Api::V2)
}

/// Runs a call that failed for lack of gas again with the highest limit. The answer says whether the limit was the only cause.
#[inline(never)]
fn retry(db: &Database, highest: u64, env: Env, mut tx: Tx, options: &Options) -> Api {
    let asked = tx.gas_limit;
    tx.gas_limit = highest;
    let done = match simulate(db, options, env, tx) {
        Ok(done) => done,
        Err(error) => return error,
    };
    match done.result {
        ExecutionResult::Success { .. } => Invalid::BasicOutOfGas(asked).into(),
        ExecutionResult::Revert { output, .. } => Invalid::Revert(RevertError::new(output)).into(),
        ExecutionResult::Halt { reason, .. } => Invalid::halt(reason, asked).into(),
    }
}

/// Two calls, as in the node's 0x2a07040.
#[inline(never)]
fn estimate(db: &Database, highest: u64, make: fn() -> (Env, Tx), options: &Options, first: bool) -> Api {
    let (env, tx) = make();
    if first {
        let error = retry(db, highest, env, tx, options);
        opaque!();
        error
    } else {
        retry(db, black_box(highest), env, tx, options)
    }
}

/// Second users of the releases that the node keeps out of line.
#[inline(never)]
fn finish(done: Result<ResultAndState, Api>, log: Log, account: Touched) -> Option<ExecutionResult> {
    black_box(&account);
    drop(log);
    opaque!();
    done.ok().map(|done| done.result)
}

#[inline(never)]
pub fn entry() {
    black_box((estimate as fn(&'static _, _, _, &'static _, _) -> _, finish as fn(_, _, _) -> _));
    black_box((std::ptr::drop_in_place::<Log> as *const (), std::ptr::drop_in_place::<Touched> as *const (), std::ptr::drop_in_place::<ExecutionResult> as *const ()));
}
