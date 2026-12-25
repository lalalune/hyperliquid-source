#![forbid(unsafe_code)]
//! Independent #115 reconstruction of `revm_interpreter::instructions::host::sload`
//! for the two HyperEVM `Context` monomorphizations at `0x2993bd0..0x2993fe2` and
//! `0x2993ff0..0x2994402` (`1,042 B` each, `component: evm`).

use revm_context::database_interface::EmptyDB;
#[cfg(any(test, feature = "control_default_local"))]
use revm_context::LocalContext;
use revm_context::{BlockEnv, CfgEnv, Context, Journal, LocalContextTr, TxEnv};
use revm_interpreter::instructions::host::sload;
use revm_interpreter::interpreter::EthInterpreter;
use revm_interpreter::InstructionContext;
use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 24-byte lazy local context matching Node #115 `Context` layout (`journal` at `+0x270`).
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

type CtxEmpty = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
type CtxNever =
    Context<BlockEnv, TxEnv, CfgEnv, up::NeverDB, Journal<up::NeverDB>, (), LazyLocal>;
#[cfg(any(test, feature = "control_default_local"))]
type CtxControlDefaultLocal =
    Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LocalContext>;

fn main() {
    #[cfg(not(feature = "control_default_local"))]
    {
        std::hint::black_box(
            sload::<EthInterpreter, CtxEmpty>
                as fn(InstructionContext<'_, CtxEmpty, EthInterpreter>) -> _,
        );
        std::hint::black_box(
            sload::<EthInterpreter, CtxNever>
                as fn(InstructionContext<'_, CtxNever, EthInterpreter>) -> _,
        );
    }
    #[cfg(feature = "control_default_local")]
    {
        std::hint::black_box(
            sload::<EthInterpreter, CtxControlDefaultLocal>
                as fn(InstructionContext<'_, CtxControlDefaultLocal, EthInterpreter>) -> _,
        );
    }
    std::hint::black_box(up::sl as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::sl2 as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::push as fn(_, _));
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm_context::primitives::{Address, U256};
    use revm_context::{JournalEntry, JournalInner, JournalTr};
    use revm_interpreter::interpreter::{ExtBytecode, InputsImpl, SharedMemory};
    use revm_interpreter::primitives::hardfork::SpecId;
    use revm_interpreter::{InstructionResult, Interpreter};
    use std::mem::offset_of;

    #[test]
    fn context_layout_matches_node115_offsets() {
        let gas_off = offset_of!(CtxEmpty, cfg) + offset_of!(CfgEnv, gas_params);
        let j_off = offset_of!(CtxEmpty, journaled_state);
        let ji_off = j_off + offset_of!(Journal<EmptyDB>, inner);
        let j_journal = ji_off + offset_of!(JournalInner<JournalEntry>, journal);
        let j_warm = ji_off + offset_of!(JournalInner<JournalEntry>, warm_addresses);
        let j_state = ji_off + offset_of!(JournalInner<JournalEntry>, state);
        let j_tx_id = ji_off + offset_of!(JournalInner<JournalEntry>, transaction_id);
        let j_db = j_off + offset_of!(Journal<EmptyDB>, database);

        assert_eq!(gas_off, 0x250);
        assert_eq!(j_off, 0x270);
        assert_eq!(j_journal, 0x288);
        assert_eq!(j_warm, 0x2b8);
        assert_eq!(j_state, 0x338);
        assert_eq!(j_tx_id, 0x390);
        assert_eq!(j_db, 0x398);

        let ctl_j = offset_of!(CtxControlDefaultLocal, journaled_state);
        assert_ne!(ctl_j, 0x270);
    }

    #[test]
    fn sload_underflow_on_empty_stack() {
        let mut host = CtxEmpty::new(EmptyDB::default(), SpecId::PRAGUE)
            .with_new_journal(Journal::new(EmptyDB::default()))
            .with_local(LazyLocal::default());
        let mut interp = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            InputsImpl::default(),
            false,
            SpecId::PRAGUE,
            100_000,
        );
        let res = sload::<EthInterpreter, CtxEmpty>(InstructionContext {
            interpreter: &mut interp,
            host: &mut host,
        });
        assert_eq!(res, Err(InstructionResult::StackUnderflow));
    }

    #[test]
    fn sload_berlin_out_of_gas_on_cold_slot_and_success_with_gas() {
        let target = Address::repeat_byte(0x42);
        let mut host = CtxEmpty::new(EmptyDB::default(), SpecId::PRAGUE)
            .with_new_journal(Journal::new(EmptyDB::default()))
            .with_local(LazyLocal::default());
        let _ = host.journaled_state.load_account(target);

        let mut inputs = InputsImpl::default();
        inputs.target_address = target;

        let mut interp_low = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            inputs.clone(),
            false,
            SpecId::PRAGUE,
            10,
        );
        assert!(interp_low.stack.push(U256::from(7u64)));
        let err = sload::<EthInterpreter, CtxEmpty>(InstructionContext {
            interpreter: &mut interp_low,
            host: &mut host,
        });
        assert_eq!(err, Err(InstructionResult::OutOfGas));

        let mut interp_ok = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            inputs,
            false,
            SpecId::PRAGUE,
            100_000,
        );
        assert!(interp_ok.stack.push(U256::from(7u64)));
        let ok = sload::<EthInterpreter, CtxEmpty>(InstructionContext {
            interpreter: &mut interp_ok,
            host: &mut host,
        });
        assert_eq!(ok, Ok(()));
        assert_eq!(interp_ok.stack.peek(0), Ok(U256::ZERO));
        assert!(interp_ok.gas.remaining() < 100_000);
    }
}
