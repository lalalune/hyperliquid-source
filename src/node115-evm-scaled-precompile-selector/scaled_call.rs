//! Scaled branch of node #115's 0x2a6ab20, up to normal input release.
//! The callback is supplied by the caller because the selector's function
//! pointers are stand-ins. The selected address identifies the real callback.
use node115_evm_scaled_precompile_selector::{scaled_precompile, Address};
use std::cell::{Ref, RefCell};
use std::ops::Range;

pub enum Input<'a> {
    Direct(&'a [u8]),
    Shared(&'a RefCell<Vec<u8>>, Range<usize>),
}

/// A valid empty slice still owns a borrow. A rejected range owns none.
fn shared_input(memory: &RefCell<Vec<u8>>, range: Range<usize>) -> Option<Ref<'_, [u8]>> {
    Ref::filter_map(memory.borrow(), |bytes| bytes.get(range)).ok()
}

/// None resumes ordinary dispatch. Only the success cost is rescaled.
/// A conflicting shared-memory borrow panics before range validation.
pub fn run_scaled<T, E>(
    enabled: bool,
    address: &Address,
    input: Input<'_>,
    gas: u64,
    invoke: impl FnOnce(&Address, &[u8], u64) -> Result<(T, u64), E>,
) -> Option<Result<(T, u64), E>> {
    if !enabled {
        return None;
    }
    let (_, divisor) = scaled_precompile(address)?;
    let guard;
    let bytes = match input {
        Input::Direct(bytes) => bytes,
        Input::Shared(memory, range) => {
            guard = shared_input(memory, range);
            guard.as_deref().unwrap_or_default()
        }
    };
    Some(
        invoke(address, bytes, gas / divisor)
            .map(|(output, cost)| (output, cost.saturating_mul(divisor))),
    )
}
