// SPDX-License-Identifier: MIT
//! Model the second lookup with its own drop and Debug table.
type Error = support::L1Error<Vec<Vec<u8>>>;
#[inline(always)]
fn lookup_by_pdi(chs: &[Dex], pdi: usize) -> Result<&Dex, Error> {
    chs.get(pdi).ok_or(Error::NoCh)
}

#[inline(always)]
pub fn get(chs: &[Dex], pdi: usize) -> &Dex {
    lookup_by_pdi(chs, pdi).unwrap()
}

#[repr(C, align(8))]
pub struct Dex([u8; 1296]);
