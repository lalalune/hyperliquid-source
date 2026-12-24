use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::interpreter::{instruction_table, interpreter::EthInterpreter, InstructionTable};
pub type Ctx = Context<BlockEnv, TxEnv, CfgEnv, &'static mut extdb::ExtDb>;
pub static TABLE: InstructionTable<EthInterpreter, Ctx> = instruction_table();
