// SPDX-License-Identifier: MIT
//! Only the vector of markets and the stride are observed here.
type Error = support::L1Error<Vec<String>>;

#[repr(C)]
pub struct Book {
    pub slots: Vec<Market>,
    rest: [u8; 488],
}

#[repr(C, align(8))]
pub struct Market([u8; 288]);

const _: () = {
    assert!(size_of::<Book>() == 512);
    assert!(size_of::<Market>() == 288);
    assert!(size_of::<Error>() == 112);
    assert!(align_of::<Error>() == 16);
};

#[inline]
fn lookup_by_pdi(dex: &[Book], pdi: usize) -> Result<&Book, Error> {
    dex.get(pdi).ok_or(Error::NoCh)
}

/// Preserve the eager error drop on the success path.
#[inline(always)]
pub fn get(dex: &[Book], pdi: usize) -> &Book {
    lookup_by_pdi(dex, pdi).unwrap()
}
