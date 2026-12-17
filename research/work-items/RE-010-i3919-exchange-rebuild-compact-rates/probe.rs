// MIT. Compiler probe of the reconstructed helper; no captured bytes embedded.
extern crate node115_funding_settlement_user as funding;
use std::collections::VecDeque;
#[unsafe(no_mangle)]
pub fn funding_rate_search(rows: &VecDeque<(u64, f64)>, key: &u64) -> Result<usize, usize> {
    funding::compact_rate_index(rows, key)
}
