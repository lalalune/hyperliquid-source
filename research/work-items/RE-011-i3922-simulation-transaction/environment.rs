//! RE-011 #3922. Snapshot of the block and configuration used at 0x2a08254.
use revm_context::{primitives::hardfork::SpecId, BlockEnv, CfgEnv};
use std::hint::black_box;

#[derive(Clone)]
pub struct Environment<S = SpecId, B = BlockEnv> {
    cfg: CfgEnv<S>,
    block: B,
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Environment>() == 0x150);
    assert!(size_of::<BlockEnv>() == 0xe0);
    assert!(offset_of!(Environment, block) == 0);
    assert!(offset_of!(Environment, cfg) == 0xe0);
    assert!(offset_of!(BlockEnv, gas_limit) == 0x90);
    assert!(offset_of!(CfgEnv, tx_gas_limit_cap) == 0x40);
    assert!(offset_of!(CfgEnv, gas_params) == 0x50);
    assert!(offset_of!(CfgEnv, disable_eip3607) == 0x63);
    assert!(offset_of!(CfgEnv, disable_base_fee) == 0x64);
    assert!(offset_of!(CfgEnv, spec) == 0x68);
};

#[inline(never)]
fn env_clone(v: &Environment) -> Environment {
    v.clone()
}

#[inline(never)]
pub fn retry(v: &Environment) {
    black_box(env_clone(v));
}
