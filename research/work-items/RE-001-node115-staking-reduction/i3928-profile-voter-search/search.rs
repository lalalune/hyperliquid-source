use std::collections::VecDeque;
#[unsafe(no_mangle)]
pub fn search(values: &VecDeque<[u8; 32]>, key: &[u8; 32]) -> Result<usize, usize> {
    values.binary_search_by(|row| row.cmp(key))
}
