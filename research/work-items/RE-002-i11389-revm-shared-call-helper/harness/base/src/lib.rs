//! A crate below all others: it is the first one that grows the interpreter memory, so the shared
//! `#[inline(never)]` instance of `resize_memory_cold::<SharedMemory>` lives here and is opaque to its users.
#![forbid(unsafe_code)]
use revm::context_interface::cfg::GasParams;
use revm::interpreter::{interpreter::EthInterpreter, Interpreter};

#[inline(never)]
pub fn grow(i: &mut Interpreter<EthInterpreter>, gas: &GasParams, at: usize, len: usize) -> bool {
    i.resize_memory(gas, at, len).is_ok()
}
