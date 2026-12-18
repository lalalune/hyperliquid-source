// MIT. Real ring search dependency, compiled separately without LTO.
use std::collections::VecDeque;
#[inline]
pub fn search(rows: &VecDeque<(usize,u64)>, key: &usize) -> Result<usize,usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}
