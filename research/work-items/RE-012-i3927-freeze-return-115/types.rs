//! Compile with the ABCI harness declarations extracted by verify.py.
use std::mem::{align_of, offset_of, size_of};

const _: () = {
    assert!(size_of::<Receipt>() == 0x168);
    assert!(size_of::<Outcome>() == 0x40);
    assert!(size_of::<Bundle>() == 0x38);
    assert!(offset_of!(Bundle, 1) == 0x20);
    assert!(size_of::<Ended>() == 0x48);
    assert!(size_of::<Option<Saved>>() == 0x80);
    assert!(offset_of!(Applied, receipts) == 0);
    assert!(offset_of!(Applied, replies) == 0x18);
    assert!(offset_of!(Applied, ended) == 0x30);
    assert!(offset_of!(Applied, saved) == 0x78);
    assert!(offset_of!(Applied, freeze_changed) == 0xf8);
    assert!(align_of::<Applied>() == 8);
    assert!(size_of::<Applied>() == 0x100);
};
