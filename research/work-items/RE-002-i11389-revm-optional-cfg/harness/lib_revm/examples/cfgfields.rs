// RE-002 #11389 (MIT): context offsets of the CfgEnv byte fields that node #115 reads at
// +0x260..+0x268 (see cfgflags.py). Needs the harness features: the disable_* fields are feature-gated.
use core::mem::offset_of;
use hl_node115_revm_w18_lib::lazy::LazyLocal;
use revm::context::{BlockEnv, CfgEnv, Context, Journal, TxEnv};
use revm::database::EmptyDB;

fn main() {
    type C = Context<BlockEnv, TxEnv, CfgEnv, EmptyDB, Journal<EmptyDB>, (), LazyLocal>;
    println!(
        "context: tx_chain_id_check {:#x} disable_nonce_check {:#x} disable_block_gas_limit {:#x} disable_eip3607 {:#x} disable_base_fee {:#x} enable_amsterdam_eip8037 {:#x} spec {:#x}",
        offset_of!(C, cfg) + offset_of!(CfgEnv, tx_chain_id_check),
        offset_of!(C, cfg) + offset_of!(CfgEnv, disable_nonce_check),
        offset_of!(C, cfg) + offset_of!(CfgEnv, disable_block_gas_limit),
        offset_of!(C, cfg) + offset_of!(CfgEnv, disable_eip3607),
        offset_of!(C, cfg) + offset_of!(CfgEnv, disable_base_fee),
        offset_of!(C, cfg) + offset_of!(CfgEnv, enable_amsterdam_eip8037),
        offset_of!(C, cfg) + offset_of!(CfgEnv, spec)
    );
}
