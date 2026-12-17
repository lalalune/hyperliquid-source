#![no_std]
use core::mem::MaybeUninit;

// ABI projections only. The tail can contain padding or inactive fields.
type Tail = MaybeUninit<[u8; 191]>;
#[repr(C)]
struct Prepared(u64, u8, Tail);
#[repr(C)]
struct Plan(u64, u8, Tail);

extern "Rust" {
    fn prepare(state: *mut (), token: u64, side: bool) -> Prepared;
    fn commit(state: *mut (), token: u64, side: bool, plan: Plan);
}

/// # Safety
/// Object-only comparison. Requires exclusive state and matching helper ABIs.
#[no_mangle]
pub unsafe fn reset(state: *mut (), token: u64, side: bool) -> u8 {
    let result = prepare(state, token, side);
    let tag = result.0;
    let code = result.1;
    if tag == 2 {
        code
    } else {
        commit(state, token, side, Plan(tag, code, result.2));
        0x11
    }
}
