// RE-002 #3929, MIT. A comparison context, not a claim about private Rust types.
#![crate_type = "lib"]
use revm::context::{BlockEnv, CfgEnv, Context, Journal, LocalContextTr, TxEnv};
use revm::database::EmptyDB;
use revm::interpreter::{
    instructions::block_info, interpreter::EthInterpreter, InstructionContext,
    InstructionExecResult,
};
use std::{
    cell::{OnceCell, RefCell},
    rc::Rc,
};

#[derive(Default)]
pub struct LazyLocal {
    memory: OnceCell<Rc<RefCell<Vec<u8>>>>,
    error: Option<Box<str>>,
}
impl LocalContextTr for LazyLocal {
    fn shared_memory_buffer(&self) -> &Rc<RefCell<Vec<u8>>> {
        self.memory.get_or_init(Default::default)
    }
    fn clear(&mut self) {
        if let Some(buffer) = self.memory.get() {
            buffer.borrow_mut().clear();
        }
        self.error = None;
    }
    fn set_precompile_error_context(&mut self, error: String) {
        self.error = Some(error.into_boxed_str());
    }
    fn take_precompile_error_context(&mut self) -> Option<String> {
        self.error.take().map(String::from)
    }
}
pub type Lazy = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
type Opcode<H> = fn(InstructionContext<'_, H, EthInterpreter>) -> InstructionExecResult;
#[no_mangle]
pub static CHAIN_LAZY: Opcode<Lazy> = block_info::chainid;
#[no_mangle]
pub static CHAIN_CONTROL: Opcode<Context> = block_info::chainid;
#[no_mangle]
pub static BLOCK: [Opcode<Lazy>; 9] = [
    block_info::difficulty,
    block_info::blob_basefee,
    block_info::block_number,
    block_info::basefee,
    block_info::chainid,
    block_info::coinbase,
    block_info::gaslimit,
    block_info::slot_num,
    block_info::timestamp,
];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_survives_clear_and_errors_are_consumed_once() {
        let mut local = LazyLocal::default();
        let memory = local.shared_memory_buffer().clone();
        memory.borrow_mut().extend_from_slice(b"hello");
        local.set_precompile_error_context("failure".to_owned());
        assert_eq!(
            local.take_precompile_error_context().as_deref(),
            Some("failure")
        );
        assert!(local.take_precompile_error_context().is_none());
        local.set_precompile_error_context(String::new());
        local.clear();
        assert!(Rc::ptr_eq(&memory, local.shared_memory_buffer()));
        assert!(memory.borrow().is_empty());
        assert!(local.take_precompile_error_context().is_none());
    }
}
