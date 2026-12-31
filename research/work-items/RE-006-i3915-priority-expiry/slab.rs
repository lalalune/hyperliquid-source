// SPDX-License-Identifier: MIT
// Only the vector at offset zero is read. Two trailing words account
// for the caller's 40-byte slab field between book +0x80 and +0xa8.
#[repr(C)]
pub struct Slab(Vec<Option<Node>>, [u64; 2]);

const _: () = {
    assert!(size_of::<Slab>() == 40);
    assert!(std::mem::offset_of!(Slab, 0) == 0);
};
