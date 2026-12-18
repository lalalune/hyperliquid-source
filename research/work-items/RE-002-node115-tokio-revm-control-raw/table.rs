//! Public REVM instruction table compiled only for offline ELF inspection.
use revm_interpreter::{host::DummyHost, interpreter::EthInterpreter, instruction_table, InstructionTable};

#[cfg(owned)]
type Host = DummyHost;

#[cfg(borrowed)]
type Host = &'static mut DummyHost;

#[cfg(boxed)]
type Host = Box<DummyHost>;

#[no_mangle]
pub static TABLE: InstructionTable<EthInterpreter, Host> = instruction_table();
