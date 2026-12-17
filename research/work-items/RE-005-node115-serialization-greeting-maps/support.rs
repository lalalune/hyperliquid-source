// Host the three stable sorts upstream of the decoder.
include!("signatures.rs");

#[inline(never)]
pub fn sort_weights(rows: &mut [([u8; 20], u64)]) {
    rows.sort_by(cmp_key);
}
