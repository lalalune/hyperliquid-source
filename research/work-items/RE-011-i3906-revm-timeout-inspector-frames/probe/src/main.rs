//! Probe for two revm-inspector 41.0.0 functions of node #115, instantiated with a timeout inspector:
//! frame_start (0x22d8eb0) and frame_end (0x22d94a0). Compiled, never run. MIT.
use std::hint::black_box;
use revm::{
    Context, InspectEvm, MainBuilder, MainContext,
    database::InMemoryDB,
    primitives::{Address, Bytes, U256, TxKind, hardfork::SpecId},
    context::{TxEnv, CfgEnv},
    state::{AccountInfo, Bytecode},
};
use revm::inspector::Inspector;
use revm::interpreter::{CallInputs, CallOutcome, interpreter::EthInterpreter};
use std::time::Instant;

pub struct TimeoutInspector {
    start: Instant,
    timeout_secs: f64,
    extra: u64,
    timed_out: bool,
}

impl TimeoutInspector {
    fn check_timed_out(&mut self) -> bool {
        if !self.timed_out {
            let start = self.start;
            let elapsed = start.elapsed().as_secs_f64();
            let elapsed = if elapsed.is_finite() { elapsed } else { 0.0 };
            self.timed_out = elapsed.partial_cmp(&self.timeout_secs).is_some_and(|o| o.is_ge());
        }
        self.timed_out
    }
}

impl<CTX> Inspector<CTX, EthInterpreter> for TimeoutInspector {
    #[inline]
    fn call(&mut self, _context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        if self.check_timed_out() {
            Some(CallOutcome::new_oog(inputs.gas_limit, inputs.return_memory_offset.clone(), inputs.reservoir))
        } else {
            None
        }
    }
    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, _outcome: &mut CallOutcome) {
        self.check_timed_out();
    }
}

#[inline(never)]
fn run_timeout_inspect(tx: TxEnv, spec: SpecId, code: Bytes, addr: Address, t: f64) -> usize {
    let mut db = InMemoryDB::default();
    let bc = Bytecode::new_legacy(code);
    db.insert_account_info(addr, AccountInfo::new(U256::from(10u64), 0, bc.hash_slow(), bc));
    let mut cfg = CfgEnv::default();
    cfg.spec = spec;
    let ctx = Context::mainnet().with_db(db).with_cfg(cfg);
    let insp = TimeoutInspector { start: Instant::now(), timeout_secs: t, extra: black_box(0), timed_out: false };
    let mut evm = ctx.build_mainnet_with_inspector(insp);
    let r = evm.inspect_one_tx(tx.clone());
    let _ = black_box(r);
    black_box(evm.inspector.extra) as usize
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let addr = black_box(Address::repeat_byte(0x11));
    let code = black_box(Bytes::from_static(&[0x60, 0x01, 0x60, 0x02, 0x01, 0x00]));
    let mut tx = TxEnv::default();
    tx.kind = TxKind::Call(addr);
    tx.gas_limit = 100_000;
    let mut acc = 0usize;
    if black_box(false) {
        acc ^= run_timeout_inspect(tx, SpecId::PRAGUE, code, addr, black_box(1.5));
    }
    black_box(acc);
}
