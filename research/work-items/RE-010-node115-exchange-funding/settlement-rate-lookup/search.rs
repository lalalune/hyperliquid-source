use std::collections::VecDeque;

#[unsafe(no_mangle)]
pub fn funding_search(rates: &VecDeque<(u64, f64)>, key: &u64) -> Result<usize, usize> {
    rates.binary_search_by(|entry| entry.0.cmp(key))
}
