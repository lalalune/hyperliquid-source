//! Clearinghouse lookups (`l1/src/dex_registry/clearinghouses.rs`: 11:29 for the first one, 17:33 by index). They are in a crate of their own because the
//! node drops their error with another copy of the drop glue than the wrappers use for theirs.
use l1err::L1Error;

#[repr(C)]
pub struct Dex {
    pub a: [u64; 0x510 / 8],
}

pub fn first(dexs: &Vec<Dex>) -> &Dex {
    dexs.first().ok_or(L1Error::NoDex).unwrap()
}

/// Another user of the drop glue in this crate, so that the crate keeps a copy.
#[inline(never)]
pub fn discard(e: L1Error) {
    drop(e);
}
