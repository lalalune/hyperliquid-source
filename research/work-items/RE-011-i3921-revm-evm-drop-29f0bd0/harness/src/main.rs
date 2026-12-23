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

use revm_context::primitives::U256;
use revm_context::result::InvalidTransaction;
pub fn ca(b: &mut U256, t: &TxEnv, bl: &BlockEnv, c: &CfgEnv) -> Result<(), InvalidTransaction> {
    *b = revm_handler::pre_execution::calculate_caller_fee(*b, t, bl, c)?;
    Ok(())
}
pub fn cb(b: &mut [U256; 2], t: &TxEnv, bl: &BlockEnv, c: &CfgEnv) -> Option<InvalidTransaction> {
    match revm_handler::pre_execution::calculate_caller_fee(b[1], t, bl, c) {
        Ok(v) => { b[0] = v; None }
        Err(e) => Some(e),
    }
}


pub struct HlP {
    pub set: std::collections::HashSet<Address, std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>>,
    pub rest: [u128; 5],
    pub flag: bool,
}
pub type DbE = up::Db40;
pub type HCtx = Context<BlockEnv, TxEnv, CfgEnv, &'static mut DbE, Journal<&'static mut DbE>, (), LazyLocal>;
pub type HlEvm = revm_context::Evm<HCtx, (), revm_handler::instructions::EthInstructions<revm_handler::interpreter::interpreter::EthInterpreter, HCtx>, HlP, revm_handler::EthFrame>;
pub type HlEvm2 = revm_context::Evm<Ctx, (), revm_handler::instructions::EthInstructions<revm_handler::interpreter::interpreter::EthInterpreter, Ctx>, HlP, revm_handler::EthFrame>;
pub unsafe fn drop_evm2(e: *mut HlEvm2) { core::ptr::drop_in_place(e) }
pub unsafe fn drop_fs(e: *mut revm_context::FrameStack<revm_handler::EthFrame>) { core::ptr::drop_in_place(e) }
pub mod de {
    pub unsafe fn drop_evm(e: *mut super::HlEvm) { core::ptr::drop_in_place(e) }
    pub unsafe fn drop_ctx(e: *mut super::HCtx) { core::ptr::drop_in_place(e) }
}
pub use de::{drop_evm, drop_ctx};


fn main() {
    std::hint::black_box(drop_evm as unsafe fn(_));
    std::hint::black_box(drop_ctx as unsafe fn(_));
    std::hint::black_box(drop_evm2 as unsafe fn(_));
    std::hint::black_box(drop_fs as unsafe fn(_));
    println!("{:#x} {:#x} {:#x} {:#x} {:#x} {:#x}", std::mem::size_of::<HlEvm>(), std::mem::offset_of!(HlEvm, instruction), std::mem::offset_of!(HlEvm, precompiles), std::mem::offset_of!(HlEvm, frame_stack), std::mem::size_of::<revm_handler::EthFrame>(), std::mem::size_of::<HCtx>());
    std::hint::black_box(ca as fn(_, _, _, _) -> _);
    std::hint::black_box(cb as fn(_, _, _, _) -> _);
    std::hint::black_box(handler::<Ctx> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(handler::<Ctx2> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(up::sl2 as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::sl as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::push as fn(_, _));
    println!("{:#x}", std::mem::offset_of!(Ctx, journaled_state));
}
