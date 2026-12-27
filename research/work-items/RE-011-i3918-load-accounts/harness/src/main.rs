//! revm-handler 41.0.0 `load_accounts` over a HyperEVM-shaped precompile provider.
#![forbid(unsafe_code)]
use revm::{
    context::{BlockEnv, Cfg, CfgEnv, ContextTr, Evm, FrameStack, Journal, JournalTr, LocalContextTr, TxEnv},
    context_interface::result::EVMError,
    database::EmptyDB,
    handler::{instructions::EthInstructions, pre_execution::load_accounts, EthFrame, EthPrecompiles, PrecompileProvider},
    interpreter::{interpreter::EthInterpreter, CallInputs, InterpreterResult},
    precompile::{PrecompileSpecId, Precompiles},
    primitives::{hardfork::SpecId, AddressSet},
    Context, Database,
};
use std::{
    cell::{OnceCell, RefCell},
    hint::black_box,
    rc::Rc,
};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Provider at evm+0x3e0: the standard set, its spec, and the warm addresses with the read precompiles.
#[repr(C)]
pub struct ReadPrecompiles {
    standard: EthPrecompiles,
    addresses: AddressSet,
    context: [u64; 11],
}

#[inline(never)]
fn addresses_with_reads(provider: &ReadPrecompiles) -> AddressSet {
    black_box(provider.standard.precompiles.addresses_set().clone())
}

impl ReadPrecompiles {
    #[inline(never)]
    fn switch(&mut self, spec: SpecId) -> bool {
        let changed = spec != self.standard.spec;
        if changed {
            self.standard.precompiles = Precompiles::new(PrecompileSpecId::from_spec_id(spec));
            self.standard.spec = spec;
            self.addresses = addresses_with_reads(self);
        }
        changed
    }
}

impl<C: ContextTr<Cfg: Cfg<Spec = SpecId>>> PrecompileProvider<C> for ReadPrecompiles {
    type Output = InterpreterResult;
    fn set_spec(&mut self, spec: SpecId) -> bool {
        self.switch(spec)
    }
    fn run(&mut self, _: &mut C, _: &CallInputs) -> Result<Option<InterpreterResult>, String> {
        black_box(&self.context);
        Ok(None)
    }
    fn warm_addresses(&self) -> &AddressSet {
        &self.addresses
    }
}

/// Local context of a node that rarely makes calls: buffer and error text are made on demand.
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

type Ctx<DB, L> = Context<BlockEnv, TxEnv, CfgEnv, DB, Journal<DB>, (), L>;
fn load_with<DB: Database, L: LocalContextTr>(db: DB, local: L) {
    let spec = black_box(SpecId::CANCUN);
    let inner = Precompiles::new(PrecompileSpecId::from_spec_id(spec));
    let provider = ReadPrecompiles { standard: EthPrecompiles { precompiles: inner, spec }, addresses: AddressSet::default(), context: black_box([0; 11]) };
    let ctx: Ctx<DB, L> = Context { block: BlockEnv::default(), tx: TxEnv::default(), cfg: CfgEnv::default(), journaled_state: Journal::new(db), chain: (), local, error: Ok(()) };
    let mut evm: Evm<_, _, _, _, EthFrame> = Evm {
        ctx,
        inspector: (),
        instruction: EthInstructions::<EthInterpreter, _>::new_mainnet_with_spec(spec),
        precompiles: provider,
        frame_stack: FrameStack::new_prealloc(8),
    };
    let load = black_box(load_accounts::<_, EVMError<DB::Error>> as fn(&mut _) -> _);
    let _ = black_box(load(black_box(&mut evm)));
}

fn main() {
    load_with(&mut EmptyDB::default(), LazyLocal::default());
}
