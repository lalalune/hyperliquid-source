// SPDX-License-Identifier: MIT
// Compile the display lookup against the actual RE-007 probe signature.
use book::{Book, LookupError, Side, side_of};
type Outcome = Result<Option<(u64, Side)>, LookupError>;
const _: fn(&Book, u64) -> Outcome = side_of;
const _: () = {
    assert!(offset_of!(Table, source) == 0x48);
    assert!(offset_of!(Book, ids) == 0);
    assert!(offset_of!(Book, rows) == 0x90);
    assert!(size_of::<book::Row>() == 0x90);
    assert!(offset_of!(book::Row, key_a) == 0x18);
    assert!(offset_of!(book::Row, key_b) == 0x38);
    assert!(size_of::<Outcome>() == 16);
    assert!(Side::A as u8 == 0 && Side::B as u8 == 1);
};
