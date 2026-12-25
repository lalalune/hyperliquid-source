//! The #115 checkpoint closure passed by the two end-of-block selectors.
#![forbid(unsafe_code)]

include!("../../../src/node115-base/src/blocking.rs");
use node115_abci_blake3::blake3_hash;
include!(env!("LINKED_SOURCE"));

#[repr(C)]
pub struct Inputs<'a> {
    pub bytes: &'a [u8],
    pub raw: &'a [u8; 32],
    pub height: &'a u64,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Inputs>() == 32);
    assert!(offset_of!(Inputs, bytes) == 0);
    assert!(offset_of!(Inputs, raw) == 16);
    assert!(offset_of!(Inputs, height) == 24);
};

#[inline(never)]
pub fn checkpoint(t: Inputs<'_>, mode: u32) -> [u8; 32] {
    run_maybe_blocking(
        move || operation(t),
        mode,
        |work| tokio::task::block_in_place(work),
    )
}

// Keep the timed application operation as a separate call. Only the dispatch
// body is compared. The height accompanies the state but is not appended.
#[inline(never)]
fn operation(t: Inputs<'_>) -> [u8; 32] {
    std::hint::black_box(*t.height);
    #[cfg(test)]
    tests::observe();
    compute_linked_l1_digest(t.bytes, t.raw)
}

#[cfg(test)]
mod tests;
