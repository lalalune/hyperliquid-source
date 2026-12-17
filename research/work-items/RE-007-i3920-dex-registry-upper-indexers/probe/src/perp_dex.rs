//! Node #115 PerpDex index projections.
use support::L1Error;
type E = L1Error<Vec<String>>;
type Row = [u64; 64];
fn lookup_by_pdi(dex: &[Row], pdi: usize) -> Result<&Row, E> {
    dex.get(pdi).ok_or(E::NoCh)
}
fn lookup_by_pdi_mut(v: &mut [Row], i: usize) -> Result<&mut Row, E> {
    v.get_mut(i).ok_or(E::NoCh)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_last() {
        let mut rows = vec![[0; 64]; 2];
        get_mut(&mut rows, 1)[63] = 9;
        assert_eq!(get(&rows, 1)[63], 9);
        assert_eq!(get(&rows, 0)[63], 0);
    }
    #[test]
    #[should_panic(expected = "NoCh")]
    fn end() {
        let _ = get(&vec![[0; 64]], 1);
    }
}
#[inline(never)]
pub fn get(dex: &Vec<Row>, pdi: usize) -> &Row {
    lookup_by_pdi(dex, pdi).unwrap()
}

#[inline(never)]
pub fn get_mut(dex: &mut Vec<Row>, pdi: usize) -> &mut Row {
    lookup_by_pdi_mut(dex, pdi).unwrap()
}
