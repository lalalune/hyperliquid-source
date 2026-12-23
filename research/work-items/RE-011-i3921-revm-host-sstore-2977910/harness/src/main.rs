//! revm-context 41.0.0 Host::sstore_skip_cold_load of Context (lazy local context), instantiated for two
//! databases with uninhabited errors, for a static comparison with node 115 0x2977910 and 0x2977cd0.
//! handler stands in for the generic revm-interpreter SSTORE handler (two call sites, generic over
//! H: Host, so the rustc MIR inliner cannot resolve the call). Built for its objects, never run. MIT.
use revm_context::{BlockEnv, CfgEnv, Context, Journal, LocalContextTr, TxEnv};
use revm_context::context_interface::host::Host;
use revm_context::database_interface::EmptyDB;
use revm_context::primitives::{Address, StorageKey, StorageValue};
use std::{cell::{OnceCell, RefCell}, rc::Rc};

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

type Ctx2 = Context<BlockEnv, TxEnv, CfgEnv, up::NeverDB, Journal<up::NeverDB>, (), LazyLocal>;
type Ctx = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
pub fn handler<H: Host + ?Sized>(c: &mut H, a: Address, k: StorageKey, v: StorageValue, berlin: bool, s: bool) -> Option<bool> {
    if berlin {
        c.sstore_skip_cold_load(a, k, v, s).ok().map(|r| r.is_cold)
    } else {
        c.sstore(a, k, v).map(|r| r.is_cold)
    }
}

fn main() {
    std::hint::black_box(handler::<Ctx> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(handler::<Ctx2> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(up::sl2 as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::sl as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::push as fn(_, _));
    println!("{:#x}", std::mem::offset_of!(Ctx, journaled_state));
}
