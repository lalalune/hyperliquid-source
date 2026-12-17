//! Node #115 clearinghouse index projections.
use support::L1Error;
type E = L1Error<Vec<String>>;
type Row = [u64; 162];
#[inline]
fn lookup_by_pdi(chs: &[Row], pdi: usize) -> Result<&Row, E> {
    chs.get(pdi).ok_or(E::NoCh)
}
#[inline(always)]
pub fn get(chs: &Vec<Row>, pdi: usize) -> &Row {
    lookup_by_pdi(chs, pdi).unwrap()
}

// The mutable lookup has a distinct unwrap Location.
#[inline(always)]
pub fn get_mut(chs: &mut Vec<Row>, pdi: usize) -> &mut Row {
    lookup_by_pdi_mut(chs, pdi).unwrap()
}

#[inline(always)]
fn lookup_by_pdi_mut(chs: &mut [Row], pdi: usize) -> Result<&mut Row, E> {
    chs.get_mut(pdi).ok_or(E::NoCh)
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

#[repr(C)]
pub struct State<const N: usize> {
    prefix: [u8; N],
    houses: Vec<Row>,
}

pub fn by_asset(asset: usize, houses: &Vec<Row>) -> &Row {
    get(houses, asset / 10_000)
}

pub fn by_asset_mut(asset: usize, houses: &mut Vec<Row>) -> &mut Row {
    get_mut(houses, asset / 10_000)
}

pub fn in_st(state: &State<0x7c0>, asset: usize) -> &Row {
    get(&state.houses, asset / 10_000)
}

pub fn in_st2(state: &State<0x1330>, asset: usize) -> &Row {
    get(&state.houses, asset / 10_000)
}

#[test]
fn asset_boundaries() {
    let mut houses = vec![[0; 162]; 2];
    by_asset_mut(9_999, &mut houses)[0] = 8;
    by_asset_mut(10_000, &mut houses)[0] = 7;
    assert_eq!(by_asset(0, &houses)[0], 8);
    assert_eq!(by_asset(19_999, &houses)[0], 7);
    let st = State { prefix: [0; 0x7c0], houses };
    assert_eq!(asset_st(10_000, &st)[0], 7);
    assert_eq!(in_st(&st, 10_000)[0], 7);
    let st2 = State { prefix: [0; 0x1330], houses: st.houses };
    assert_eq!(asset_st2(9_999, &st2)[0], 8);
    assert_eq!(in_st2(&st2, 9_999)[0], 8);
}

#[test]
#[should_panic(expected = "NoCh")]
fn first_missing_asset() {
    let _ = by_asset(20_000, &vec![[0; 162]; 2]);
}

pub fn asset_st(asset: usize, state: &State<0x7c0>) -> &Row {
    get(&state.houses, asset / 10_000)
}

pub fn asset_st2(asset: usize, state: &State<0x1330>) -> &Row {
    get(&state.houses, asset / 10_000)
}
