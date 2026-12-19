pub type Row = ([u8; 20], [u8; 2]);
#[inline]
pub fn order(v: &mut [Row]) {
    v.sort_by(|a, b| a.0.cmp(&b.0));
}
pub fn retain(v: &mut [Row]) {
    order(v)
}
