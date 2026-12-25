//! Clearinghouse lookups. They are in a crate of their own because the node drops the error of `get` with another copy of the drop glue than the
//! wrappers use for theirs, and calls `at` across a crate boundary.
use l1err::L1Error;
use std::hint::black_box;

#[repr(C)]
pub struct Dex {
    pub a: [u64; 0x510 / 8],
}

/// `l1/src/dex_registry/clearinghouses.rs:11:29`
pub fn get(dexs: &Vec<Dex>, dex: usize) -> &Dex {
    dexs.get(dex).ok_or(L1Error::NoDex).unwrap()
}

/// 0x446b370
#[inline(never)]
pub fn at(dexs: &Vec<Dex>, dex: usize) -> &Dex {
    if black_box(false) { panic!() }
    &black_box(dexs)[dex]
}

/// Another user of the drop glue in this crate, so that the crate keeps a copy.
#[inline(never)]
pub fn discard(e: L1Error) {
    drop(e);
}
