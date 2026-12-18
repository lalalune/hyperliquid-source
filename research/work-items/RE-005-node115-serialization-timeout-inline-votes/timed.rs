pub struct Timed(pub u64, pub [u64; 4], pub [u64; 4], pub u8);
#[inline(never)]
pub fn host_timed(rows: &mut [([u8; 20], Timed)]) {
    rows.sort_by(cmp_key);
}
