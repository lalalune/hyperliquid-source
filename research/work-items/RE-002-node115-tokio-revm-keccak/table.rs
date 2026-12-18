//! Public REVM 41.0.0 host layout witnesses for Linux node #115.
use core::mem::{offset_of, size_of};
use revm_context::{BlockEnv, CfgEnv, Context, Journal, LocalContext, TxEnv};
use revm_context::database_interface::EmptyDB;
use revm_interpreter::{instruction_table, interpreter::EthInterpreter, InstructionTable};

mod indirect {
    use super::LocalContext;
    use revm_context::LocalContextTr;
    use std::{cell::RefCell, rc::Rc};

    pub struct Indirect<T>(pub T);

    impl<T: core::ops::DerefMut<Target = LocalContext>> LocalContextTr for Indirect<T> {
        fn shared_memory_buffer(&self) -> &Rc<RefCell<Vec<u8>>> {
            self.0.shared_memory_buffer()
        }

        fn clear(&mut self) {
            self.0.clear();
        }

        fn set_precompile_error_context(&mut self, message: String) {
            self.0.set_precompile_error_context(message);
        }

        fn take_precompile_error_context(&mut self) -> Option<String> {
            self.0.take_precompile_error_context()
        }
    }
}

#[cfg(not(any(feature = "borrowed", feature = "pinned")))]
type Local = indirect::Indirect<Box<LocalContext>>;
#[cfg(feature = "borrowed")]
type Local = indirect::Indirect<&'static mut LocalContext>;
#[cfg(feature = "pinned")]
type Local = indirect::Indirect<std::pin::Pin<Box<LocalContext>>>;

type Db = EmptyDB;
type Host = Context<BlockEnv, TxEnv, CfgEnv, Db, Journal<Db>, (), Local>;

#[no_mangle]
pub static TABLE: InstructionTable<EthInterpreter, Host> = instruction_table();

#[no_mangle]
pub static LAYOUT: [usize; 10] = [
    size_of::<BlockEnv>(),
    size_of::<TxEnv>(),
    size_of::<CfgEnv>(),
    offset_of!(CfgEnv, gas_params),
    offset_of!(Host, tx),
    offset_of!(Host, block),
    offset_of!(Host, cfg),
    offset_of!(Host, local),
    offset_of!(Host, journaled_state),
    offset_of!(CfgEnv, chain_id),
];
