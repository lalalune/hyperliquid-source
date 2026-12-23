use std::collections::VecDeque;
#[repr(C)]
pub struct Row(pub u64, pub [u64; 6]);
#[unsafe(no_mangle)]
pub fn search(rows: &VecDeque<Row>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|r| r.0.cmp(key))
}
