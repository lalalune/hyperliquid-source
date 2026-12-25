//! Not from the node: other users of `Vec::reserve`.
pub fn go(n: usize) -> usize {
    let mut rows: Vec<(u64, String)> = (0..n).map(|i| (i as u64 ^ 77, i.to_string())).collect();
    rows.sort();
    rows.len()
}
