use std::alloc::{Layout, System, GlobalAlloc};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy)]
pub struct BaseFeeParams {
    pub max_change_denominator: u128,
    pub elasticity_multiplier: u128,
}

#[inline(never)]
pub fn calc_next_block_base_fee(
    base_fee: u64,
    gas_limit: u64,
    gas_used: u64,
    params: BaseFeeParams,
) -> u64 {
    std::hint::black_box(
        base_fee
            ^ gas_limit
            ^ gas_used
            ^ (params.max_change_denominator as u64)
            ^ (params.elasticity_multiplier as u64),
    )
}

#[repr(C)]
pub struct BytecodeInner {
    pub raw: [u8; 0x70],
}

pub static EMPTY_BYTECODE: OnceLock<Arc<BytecodeInner>> = OnceLock::new();
pub static EMPTY_BYTECODE_2: OnceLock<Arc<BytecodeInner>> = OnceLock::new();
pub static FOLD_SECRET: [u64; 4] = [1, 2, 3, 4];

#[inline(never)]
pub fn make_empty_bytecode() -> Arc<BytecodeInner> {
    std::hint::black_box(Arc::new(BytecodeInner { raw: [0; 0x70] }))
}

#[inline]
pub fn empty_bytecode() -> Arc<BytecodeInner> {
    Arc::clone(EMPTY_BYTECODE.get_or_init(make_empty_bytecode))
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn _rjem_malloc(size: usize) -> *mut u8 {
    let layout = Layout::from_size_align_unchecked(size.max(1), 8);
    System.alloc(layout)
}

#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn _rjem_sdallocx(ptr: *mut u8, size: usize, _flags: i32) {
    let layout = Layout::from_size_align_unchecked(size.max(1), 8);
    System.dealloc(ptr, layout);
}
