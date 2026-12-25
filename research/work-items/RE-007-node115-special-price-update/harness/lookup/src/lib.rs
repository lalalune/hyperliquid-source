//! Stand-in for the crate with the clearinghouse list (l1/src/dex_registry/clearinghouses.rs in the node).
//! It owns the copy of the error drop glue at 0x44e0810.
use l1err::L1Error;
use oracle::{Meta, ReferenceOracle};

#[repr(C)]
pub struct Clearinghouse {
    pub meta: Meta,
    pub words: [u64; 0x160 / 8 - 11],
    pub oracle: ReferenceOracle,
    pub rest: [u64; (0x510 - 0x160) / 8 - 20],
}
const _: [(); 0x510] = [(); std::mem::size_of::<Clearinghouse>()];
const _: [(); 0x160] = [(); std::mem::offset_of!(Clearinghouse, oracle)];

pub struct Clearinghouses(pub Vec<Clearinghouse>);

impl Clearinghouses {
    pub fn get_mut(&mut self, dex: usize) -> Result<&mut Clearinghouse, L1Error> {
        self.0.get_mut(dex).ok_or(L1Error::UnknownDex)
    }
    /// Dex 0. The node panics here at `clearinghouses.rs:17:33`.
    pub fn main_dex(&mut self) -> &mut Clearinghouse {
        self.get_mut(0).unwrap()
    }
}

/// Second user of this crate's drop glue copy, so that it stays an out-of-line function.
#[inline(never)]
pub fn discard(e: L1Error) {
    drop(e)
}
