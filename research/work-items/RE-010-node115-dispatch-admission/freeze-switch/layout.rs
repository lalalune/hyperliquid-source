// Reuse the validated 32-byte pair and 344-byte token layout. Unobserved
// exchange storage is opaque and may change across a separate helper call.
use std::cell::Cell;
include!("model.rs");

#[repr(C)]
pub struct Exchange {
    pub prefix: Cell<[u8; 0x90]>,
    pub spot: Spot,
}

pub fn fixture(user: User) -> Exchange {
    let tokens = [0, 1, 2].map(|mode| Token {
        before: [0; 16],
        mode,
        other: 0,
        frozen: BTreeSet::from([user]),
        tail: [0; 0x158 - 0x30],
    });
    Exchange {
        prefix: Cell::new([0; 0x90]),
        spot: Spot {
            pairs: vec![[0, 1, 0, 0], [1, usize::MAX, 0, 0]],
            tokens: tokens.into(),
        },
    }
}
