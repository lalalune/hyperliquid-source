//! Indexed clearinghouse access. The verifier checks the panic site.
use support::{Ch, L1Error};
type E = L1Error<Vec<String>>;
#[inline]
fn lookup_by_pdi(chs: &[Ch], pdi: usize) -> Result<&Ch, E> {
    chs.get(pdi).ok_or(E::NoCh)
}

#[inline]
pub fn get(chs: &[Ch], pdi: usize) -> &Ch {
    lookup_by_pdi(chs, pdi).unwrap()
}
