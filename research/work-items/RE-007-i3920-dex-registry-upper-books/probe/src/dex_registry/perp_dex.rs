use crate::books::Books;
use support::L1Error;
type E = L1Error<Vec<String>>;

#[repr(C)]
pub struct Row {
    pub books: Books,
    pub tail: [u8; 0x200 - 24],
}

#[repr(C)]
pub struct State<const N: usize> {
    pub prefix: [u8; N],
    pub dexes: Vec<Row>,
}

#[inline(always)]
fn lookup_by_pdi(dex: &[Row], pdi: usize) -> Result<&Row, E> {
    dex.get(pdi).ok_or(E::NoCh)
}

#[inline(always)]
fn lookup_by_pdi_mut(v: &mut [Row], i: usize) -> Result<&mut Row, E> {
    v.get_mut(i).ok_or(E::NoCh)
}

#[inline(always)]
pub fn get(dex: &[Row], pdi: usize) -> &Row {
    lookup_by_pdi(dex, pdi).unwrap()
}

#[inline(always)]
pub fn get_mut(dex: &mut [Row], pdi: usize) -> &mut Row {
    lookup_by_pdi_mut(dex, pdi).unwrap()
}
