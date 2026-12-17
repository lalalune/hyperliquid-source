//! Node #115 clearinghouse index projections.
use support::L1Error;
type E = L1Error<Vec<String>>;
type Row = [u64; 162];
#[inline]
fn lookup_by_pdi(chs: &[Row], pdi: usize) -> Result<&Row, E> {
    chs.get(pdi).ok_or(E::NoCh)
}
#[inline(never)]
pub fn get(chs: &Vec<Row>, pdi: usize) -> &Row {
    lookup_by_pdi(chs, pdi).unwrap()
}
fn lookup_by_pdi_mut(chs: &mut [Row], pdi: usize) -> Result<&mut Row, E> {
    chs.get_mut(pdi).ok_or(E::NoCh)
}
pub fn get_mut(chs: &mut Vec<Row>, pdi: usize) -> &mut Row {
    lookup_by_pdi_mut(chs, pdi).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_first() {
        let mut rows = vec![[0; 162]; 2];
        get_mut(&mut rows, 0)[161] = 9;
        assert_eq!(get(&rows, 0)[161], 9);
        assert_eq!(get(&rows, 1)[161], 0);
    }

    #[test]
    #[should_panic(expected = "NoCh")]
    fn empty() {
        let _ = get_mut(&mut vec![], usize::MAX);
    }
}
