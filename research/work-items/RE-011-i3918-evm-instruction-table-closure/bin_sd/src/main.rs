#![forbid(unsafe_code)]
use revm_context::database_interface::EmptyDB;
#[cfg(any(test, feature = "control_default_local"))]
use revm_context::LocalContext;
use revm_context::{BlockEnv, CfgEnv, Context, Journal, LocalContextTr, TxEnv};
use revm_interpreter::instructions::host::selfdestruct;
use revm_interpreter::interpreter::EthInterpreter;
use revm_interpreter::InstructionContext;
use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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

#[cfg(any(test, not(feature = "control_default_local")))]
type Ctx1 = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
#[cfg(not(feature = "control_default_local"))]
type Ctx2 = Context<BlockEnv, TxEnv, CfgEnv, up_sd::NeverDB, Journal<up_sd::NeverDB>, (), LazyLocal>;
#[cfg(any(test, feature = "control_default_local"))]
type CtxControl = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LocalContext>;

fn main() {
    #[cfg(not(feature = "control_default_local"))]
    {
        std::hint::black_box(
            selfdestruct::<EthInterpreter, Ctx1>
                as fn(InstructionContext<'_, Ctx1, EthInterpreter>) -> _,
        );
        std::hint::black_box(
            selfdestruct::<EthInterpreter, Ctx2>
                as fn(InstructionContext<'_, Ctx2, EthInterpreter>) -> _,
        );
    }
    #[cfg(feature = "control_default_local")]
    std::hint::black_box(
        selfdestruct::<EthInterpreter, CtxControl>
            as fn(InstructionContext<'_, CtxControl, EthInterpreter>) -> _,
    );
    std::hint::black_box(up_sd::push_je as *const ());
    std::hint::black_box(up_sd::push_addr as *const ());
    std::hint::black_box(up_sd::load_opt1 as *const ());
    std::hint::black_box(up_sd::load_opt2 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm_context::primitives::{Address, U256};
    use revm_context::JournalTr;
    use revm_interpreter::interpreter::{ExtBytecode, InputsImpl, SharedMemory};
    use revm_interpreter::primitives::hardfork::SpecId;
    use revm_interpreter::{InstructionResult, Interpreter};
    use std::mem::offset_of;

    #[test]
    fn selfdestruct_context_offsets_and_control() {
        assert_eq!(offset_of!(Ctx1, journaled_state), 0x270);
        assert_eq!(offset_of!(Ctx1, cfg) + offset_of!(CfgEnv, gas_params), 0x250);
        assert_ne!(offset_of!(CtxControl, journaled_state), 0x270);
    }

    #[test]
    fn selfdestruct_static_call_and_underflow_and_success() {
        let target = Address::repeat_byte(0x11);
        let beneficiary = Address::repeat_byte(0x22);
        let mut host = Ctx1::new(EmptyDB::default(), SpecId::PRAGUE)
            .with_new_journal(Journal::new(EmptyDB::default()))
            .with_local(LazyLocal::default());
        let _ = host.journaled_state.load_account(target);

        let mut inputs = InputsImpl::default();
        inputs.target_address = target;

        // Static call rejected
        let mut interp_static = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            inputs.clone(),
            true,
            SpecId::PRAGUE,
            100_000,
        );
        let err_static = selfdestruct::<EthInterpreter, Ctx1>(InstructionContext {
            interpreter: &mut interp_static,
            host: &mut host,
        });
        assert_eq!(err_static, Err(InstructionResult::StateChangeDuringStaticCall));

        // Empty stack -> StackUnderflow
        let mut interp_empty = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            inputs.clone(),
            false,
            SpecId::PRAGUE,
            100_000,
        );
        let err_underflow = selfdestruct::<EthInterpreter, Ctx1>(InstructionContext {
            interpreter: &mut interp_empty,
            host: &mut host,
        });
        assert_eq!(err_underflow, Err(InstructionResult::StackUnderflow));

        // Valid non-static selfdestruct succeeds and halts with SelfDestruct
        let mut interp_ok = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            inputs,
            false,
            SpecId::PRAGUE,
            100_000,
        );
        assert!(interp_ok.stack.push(U256::from_be_slice(beneficiary.as_slice())));
        let ok = selfdestruct::<EthInterpreter, Ctx1>(InstructionContext {
            interpreter: &mut interp_ok,
            host: &mut host,
        });
        assert_eq!(ok, Err(InstructionResult::SelfDestruct));
        assert!(interp_ok.gas.remaining() < 100_000);
    }
}
