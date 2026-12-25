#![forbid(unsafe_code)]
use revm_context::{BlockEnv, CfgEnv, Context, Journal, LocalContextTr, TxEnv};
use revm_database::CacheDB;
use revm_interpreter::instructions::host::blockhash;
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

type Db<'a> = &'a mut CacheDB<&'a up_bh::Store>;
#[cfg(any(test, not(feature = "control_default_local")))]
type Ctx<'a> = Context<BlockEnv, TxEnv, CfgEnv, Db<'a>, Journal<Db<'a>>, (), LazyLocal>;
#[cfg(any(test, feature = "control_default_local"))]
type CtxControl<'a> = Context<BlockEnv, TxEnv, CfgEnv, CacheDB<&'a up_bh::Store>, Journal<CacheDB<&'a up_bh::Store>>, (), LazyLocal>;

fn main() {
    #[cfg(not(feature = "control_default_local"))]
    std::hint::black_box(
        blockhash::<EthInterpreter, Ctx<'static>>
            as fn(InstructionContext<'_, Ctx<'static>, EthInterpreter>) -> _,
    );
    #[cfg(feature = "control_default_local")]
    std::hint::black_box(
        blockhash::<EthInterpreter, CtxControl<'static>>
            as fn(InstructionContext<'_, CtxControl<'static>, EthInterpreter>) -> _,
    );
    std::hint::black_box(up_bh::insert_bh as *const ());
    std::hint::black_box(up_bh::store_block_hash as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm_context::primitives::U256;
    use revm_interpreter::interpreter::{ExtBytecode, InputsImpl, SharedMemory};
    use revm_interpreter::primitives::hardfork::SpecId;
    use revm_interpreter::{InstructionResult, Interpreter};
    use std::mem::offset_of;

    #[test]
    fn blockhash_context_offsets_and_control() {
        assert_eq!(offset_of!(Ctx<'static>, journaled_state), 0x270);
        assert_eq!(
            offset_of!(Ctx<'static>, cfg) + offset_of!(CfgEnv, gas_params),
            0x250
        );
        assert_eq!(offset_of!(Ctx<'static>, journaled_state) + offset_of!(Journal<Db<'static>>, database), 0x398);
        assert_ne!(offset_of!(CtxControl<'static>, journaled_state) + offset_of!(Journal<CacheDB<&'static up_bh::Store>>, database), 0x398);
    }

    #[test]
    fn blockhash_underflow_bounds_and_cache_hit() {
        let store = up_bh::Store(0x55);
        let mut cache = CacheDB::new(&store);
        let mut blk = BlockEnv::default();
        blk.number = U256::from(300u64);
        let mut host = Ctx::new(&mut cache, SpecId::PRAGUE)
            .with_block(blk)
            .with_local(LazyLocal::default());

        // Empty stack -> StackUnderflow
        let mut interp = Interpreter::<EthInterpreter>::new(
            SharedMemory::new(),
            ExtBytecode::default(),
            InputsImpl::default(),
            false,
            SpecId::PRAGUE,
            100_000,
        );
        let err = blockhash::<EthInterpreter, Ctx<'_>>(InstructionContext {
            interpreter: &mut interp,
            host: &mut host,
        });
        assert_eq!(err, Err(InstructionResult::StackUnderflow));

        // Current block (300) and too-old block (40, diff=260 > 256) -> ZERO
        for n in [300u64, 301u64, 40u64] {
            assert!(interp.stack.push(U256::from(n)));
            assert_eq!(
                blockhash::<EthInterpreter, Ctx<'_>>(InstructionContext {
                    interpreter: &mut interp,
                    host: &mut host,
                }),
                Ok(())
            );
            assert_eq!(interp.stack.pop(), Ok(U256::ZERO));
        }

        // Valid recent block (299) -> returns Store hash and caches it
        assert!(interp.stack.push(U256::from(299u64)));
        assert_eq!(
            blockhash::<EthInterpreter, Ctx<'_>>(InstructionContext {
                interpreter: &mut interp,
                host: &mut host,
            }),
            Ok(())
        );
        let expected = U256::from_be_bytes(up_bh::store_block_hash(&store, 299).0);
        assert_eq!(interp.stack.pop(), Ok(expected));
        assert!(host.journaled_state.database.cache.block_hashes.contains_key(&U256::from(299u64)));
    }
}
