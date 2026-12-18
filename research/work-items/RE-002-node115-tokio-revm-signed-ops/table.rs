//! Public REVM instruction table compiled only for offline ELF inspection.
use revm_interpreter::{host::DummyHost, interpreter::EthInterpreter, instruction_table, InstructionTable};

type Host = DummyHost;

#[no_mangle]
pub static TABLE: InstructionTable<EthInterpreter, Host> = instruction_table();
