use support::L1Error;
type E = L1Error<Vec<String>>;
type Row = [u64; 64];
#[inline(always)]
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
#[inline(always)]
pub fn get(dex: &Vec<Row>, pdi: usize) -> &Row {
    lookup_by_pdi(dex, pdi).unwrap()
}

#[inline(never)]
pub fn get_mut(dex: &mut Vec<Row>, pdi: usize) -> &mut Row {
    lookup_by_pdi_mut(dex, pdi).unwrap()
}

#[repr(C)]
pub struct State<const N: usize> {
    prefix: [u8; N],
    dexes: Vec<Row>,
}

pub fn asset_st(asset: usize, state: &State<0x3ac0>) -> &Row {
    get(&state.dexes, asset / 10_000)
}

pub fn asset_st2(asset: usize, state: &State<0x4630>) -> &Row {
    get(&state.dexes, asset / 10_000)
}

#[test]
fn state_selector_boundary() {
    let st = State { prefix: [0; 0x3ac0], dexes: vec![[3; 64], [7; 64]] };
    assert_eq!(asset_st(9_999, &st)[0], 3);
    assert_eq!(asset_st(10_000, &st)[0], 7);
    let st2 = State { prefix: [0; 0x4630], dexes: st.dexes };
    assert_eq!(asset_st2(9_999, &st2)[0], 3);
    assert_eq!(asset_st2(10_000, &st2)[0], 7);
}
