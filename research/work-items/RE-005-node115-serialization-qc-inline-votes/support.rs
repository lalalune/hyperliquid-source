pub struct Vote(pub [u64; 4], pub [u64; 4], pub u8);
#[inline]
pub fn cmp_key<K: Ord, V>(a: &(K, V), b: &(K, V)) -> std::cmp::Ordering {
    a.0.cmp(&b.0)
}
#[inline(never)]
pub fn host_sort(rows: &mut [([u8; 20], Vote)]) {
    rows.sort_by(cmp_key);
}
