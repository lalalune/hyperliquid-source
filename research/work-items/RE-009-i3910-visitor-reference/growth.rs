// Alignment and element-size controls for the checkpoint Vec specializations.
#[repr(align(32))]
pub struct Aligned(pub [u8; 32]);
pub fn append_aligned(rows: &mut Vec<Aligned>, item: Aligned) {
    rows.push(item)
}
