//! Freeze height range check over a second state layout (pending at +0x10e8).
//! 0x2bee670 and 0x54c9a90 (235 B each) are two node copies of this one function.
//! Field and type names are stand-ins; 0x54c9b80 is the same code with pending at +0x1c58.
use std::sync::LazyLock;

#[repr(C)]
pub struct FreezeState {
    pub pad0: [u8; 0x28],
    pub base: u64,
    pub pad1: [u8; 0x10e8 - 0x30],
    pub pending: Option<u64>,
}

#[repr(u16)]
pub enum FreezeErr {
    Pad([u128; 6]) = 0,
    OutOfRange(u64) = 0x76,
    AlreadyQueued(u64) = 0x77,
    Last = 417,
}

static FREEZE_LAZY: LazyLock<[u64; 3]> = LazyLock::new(|| std::hint::black_box([1, 2, 3]));

macro_rules! freeze {
    ($($name:ident),*) => {
        $(
            #[inline(never)]
            #[no_mangle]
            pub fn $name(state: &mut FreezeState, target: u64) -> Result<(), FreezeErr> {
                let _ = *FREEZE_LAZY;
                if let Some(prev) = state.pending {
                    if target >= prev {
                        return Err(FreezeErr::AlreadyQueued(prev));
                    }
                }
                let base = state.base;
                if target < base {
                    return Err(FreezeErr::OutOfRange(target));
                }
                let (sum, carry) = base.overflowing_add(50_000);
                let max = if carry { base.saturating_add(50_000) } else { sum };
                if target <= max {
                    state.pending = Some(target);
                    Ok(())
                } else {
                    Err(FreezeErr::OutOfRange(target))
                }
            }
        )*
    };
}

freeze!(set_freeze_10e8);
