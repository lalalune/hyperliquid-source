// MIT. Concrete replacement for the batch-3 probe's opaque ring search.
// VecDeque uses the two physical spans, including its pivot equality shortcut.
#[inline(always)]
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    rows.binary_search_by(|(candidate, _)| candidate.cmp(key))
}
