// MIT. Compile-time witness only, no executable.
#[path = "../../../src/net-utils/vendor/rand_chacha-0.3.1/src/guts.rs"]
mod guts;

use guts::ChaCha;
use ppv_lite86::vec128_storage as Slot;
use std::mem::{align_of, offset_of, size_of};

const fn require_bytes<T: zerocopy::FromBytes + zerocopy::IntoBytes>() {}

const _: () = {
    require_bytes::<Slot>();
    assert!(size_of::<Slot>() == 16 && align_of::<Slot>() == 16);
    assert!(size_of::<ChaCha>() == 48 && align_of::<ChaCha>() == 16);
    assert!(offset_of!(ChaCha, b) == 0);
    assert!(offset_of!(ChaCha, c) == 16);
    assert!(offset_of!(ChaCha, d) == 32);
};

fn check_fields(state: ChaCha) -> [Slot; 3] {
    [state.b, state.c, state.d]
}
