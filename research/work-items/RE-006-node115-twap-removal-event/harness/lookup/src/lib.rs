//! Stand-in for the crate with the clearinghouse list (l1/src/dex_registry/clearinghouses.rs in the node).
//! It owns the copy of the error drop glue at 0x44e0810.
use l1err::L1Error;

pub struct Row { pub name: String, pub words: [u8; 5], pub decimals: u8 }
const _: [(); 0x20] = [(); std::mem::size_of::<Row>()];
#[repr(C)]
pub struct Meta { pub rows: Vec<Row>, pub words: [u64; 7], pub dex: usize }
#[repr(C)]
pub struct Clearinghouse { pub meta: Meta, pub words: [u64; 0x510 / 8 - 11] }
const _: [(); 0x510] = [(); std::mem::size_of::<Clearinghouse>()];
pub struct Clearinghouses(pub Vec<Clearinghouse>);
impl Clearinghouses {
    pub fn get(&self, dex: usize) -> Result<&Clearinghouse, L1Error> { self.0.get(dex).ok_or(L1Error::UnknownDex) }
    pub fn of_asset(&self, asset: usize) -> &Clearinghouse { self.get(asset / 10_000).unwrap() }
}

/// Second user of this crate's drop glue copy, so that it stays an out-of-line function.
#[inline(never)]
pub fn discard(e: L1Error) { drop(e) }
