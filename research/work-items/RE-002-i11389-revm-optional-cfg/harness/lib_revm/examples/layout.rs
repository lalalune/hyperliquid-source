// RE-002 #11389 (MIT): print where Context puts cfg, gas parameters and the journal for the lazy
// comparison context of this harness. Run with the harness features (see README).
use core::mem::{offset_of, size_of};
use hl_node115_revm_w18_lib::lazy::LazyLocal;
use revm::context::{BlockEnv, CfgEnv, Context, Journal, TxEnv};
use revm::database::EmptyDB;

fn main() {
    type C = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
    println!(
        "size_of CfgEnv {:#x}, context: cfg {:#x} gas_params {:#x} journal inner {:#x}",
        size_of::<CfgEnv>(),
        offset_of!(C, cfg),
        offset_of!(C, cfg) + offset_of!(CfgEnv, gas_params),
        offset_of!(C, journaled_state) + offset_of!(Journal<EmptyDB>, inner)
    );
}
