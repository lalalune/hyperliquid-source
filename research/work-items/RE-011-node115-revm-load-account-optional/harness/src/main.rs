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
type Ctx3 = Context<BlockEnv, TxEnv, CfgEnv, up::NeverDB3, Journal<up::NeverDB3>, (), LazyLocal>;
type Ctx = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
pub fn handler<H: Host + ?Sized>(c: &mut H, a: Address, k: StorageKey, v: StorageValue, berlin: bool, s: bool) -> Option<bool> {
    if berlin {
        c.sstore_skip_cold_load(a, k, v, s).ok().map(|r| r.is_cold)
    } else {
        c.sstore(a, k, v).map(|r| r.is_cold)
    }
}

pub fn lhandler<H: Host + ?Sized>(c: &mut H, a: Address, k: StorageKey, berlin: bool, s: bool) -> Option<bool> {
    if berlin {
        c.sload_skip_cold_load(a, k, s).ok().map(|r| r.is_cold)
    } else {
        c.sload(a, k).map(|r| r.is_cold)
    }
}

#[inline(never)]
pub fn gm<'a>(s: &'a mut revm_context::state::EvmState, a: &Address) -> Option<&'a mut revm_context::state::Account> { s.get_mut(a) }

#[inline(never)]
pub fn lc1(j: &mut revm_context::JournalInner<revm_context::JournalEntry>, db: &mut &mut up::Db, a: Address) -> (usize, bool) {
    let r = j.load_code(db, a).unwrap();
    (r.data as *const _ as usize, r.is_cold)
}

#[inline(never)]
pub fn lc2<'a>(j: &'a mut revm_context::JournalInner<revm_context::JournalEntry>, db: &'a mut &'a mut up::Db, a: Address) -> Result<revm_context::context_interface::journaled_state::StateLoad<&'a revm_context::state::Account>, core::convert::Infallible> {
    j.load_code(db, a)
}

#[inline(never)]
pub fn lo0<'a>(j: &'a mut revm_context::JournalInner<revm_context::JournalEntry>, db: &'a mut &'a mut up::Db, a: Address) -> bool {
    match j.load_account_optional(db, a, true, false) { Ok(r) => r.is_cold ^ (r.data.info.nonce == 0), Err(_) => false }
}
#[inline(never)]
pub fn lo1<'a>(j: &'a mut revm_context::JournalInner<revm_context::JournalEntry>, db: &'a mut &'a mut up::Db, a: Address) -> bool {
    match j.load_account_optional(db, a, true, false) { Ok(r) => r.is_cold ^ (r.data.info.nonce == 1), Err(_) => false }
}
#[inline(never)]
pub fn lo2<'a>(j: &'a mut revm_context::JournalInner<revm_context::JournalEntry>, db: &'a mut &'a mut up::Db, a: Address) -> bool {
    match j.load_account_optional(db, a, true, false) { Ok(r) => r.is_cold ^ (r.data.info.nonce == 2), Err(_) => false }
}

fn main() {
    std::hint::black_box(handler::<Ctx> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(handler::<Ctx3> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(gm as fn(_, _) -> _);
    std::hint::black_box(lc1 as fn(_, _, _) -> _);
    std::hint::black_box(lc2 as fn(_, _, _) -> _);
    std::hint::black_box(lo0 as fn(_, _, _) -> _);
    std::hint::black_box(lo1 as fn(_, _, _) -> _);
    std::hint::black_box(lo2 as fn(_, _, _) -> _);

    std::hint::black_box(up::lam as fn(_, _, _, _) -> _);
    std::hint::black_box(dn::lo3 as fn(_, _, _, _, _) -> _);
    std::hint::black_box(dn::lo4 as fn(_, _, _) -> _);
    std::hint::black_box(dn::b::bd as fn() -> _);
    std::hint::black_box(dn::b::bulk1 as fn(_, _, _) -> _);
    std::hint::black_box(dn::b::bulk2 as fn(_, _, _) -> _);
    std::hint::black_box(dn::r::bulk3 as fn(_, _, _) -> _);
    std::hint::black_box(dn::r::bulk4 as fn(_, _, _) -> _);
    std::hint::black_box(lhandler::<Ctx> as fn(_, _, _, _, _) -> _);
    std::hint::black_box(lhandler::<Ctx2> as fn(_, _, _, _, _) -> _);
    std::hint::black_box(handler::<Ctx2> as fn(_, _, _, _, _, _) -> _);
    std::hint::black_box(up::sl2 as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::sl as fn(_, _, _, _, _, _, _) -> bool);
    std::hint::black_box(up::push as fn(_, _));
    println!("{:#x}", std::mem::offset_of!(Ctx, journaled_state));
}
