pub struct Signature(pub [u64; 4], pub [u64; 4], pub u8);
#[inline]
pub fn cmp_key<K: Ord, V>(a: &(K, V), b: &(K, V)) -> std::cmp::Ordering {
    a.0.cmp(&b.0)
}
#[inline(never)]
pub fn sort_left(rows: &mut [([u8; 20], Signature)]) {
    rows.sort_by(cmp_key);
}
pub struct Proof(pub [u64; 4], pub [u64; 4], pub u8);
#[inline(never)]
pub fn sort_right(rows: &mut [([u8; 20], Proof)]) {
    rows.sort_by(cmp_key);
}
