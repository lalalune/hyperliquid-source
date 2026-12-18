// Substitute this method in the MIT priority-range probe.
impl<K: Ord, V> L1Map<K, V> {
    pub fn range<R: std::ops::RangeBounds<K>>(&self, range: R) -> Range<'_, K, V> {
        use Bound::*;
        let empty = match (range.start_bound(), range.end_bound()) {
            (Excluded(s), Excluded(e)) => s >= e,
            (s, Included(e)) => {
                if matches!(s, Unbounded) {
                    false
                } else {
                    match s {
                        Included(s) | Excluded(s) => s > e,
                        Unbounded => unreachable!(),
                    }
                }
            }
            (Included(s), Excluded(e)) => s > e,
            _ => false,
        };
        if empty {
            return Range::Empty;
        }
        match self {
            Self::Small(rows) => {
                let start = match range.start_bound() {
                    Included(k) => rows.partition_point(|(r, _)| r < k),
                    Excluded(k) => rows.partition_point(|(r, _)| r <= k),
                    Unbounded => 0,
                };
                let end = match range.end_bound() {
                    Included(k) => rows.partition_point(|(r, _)| r <= k),
                    Excluded(k) => rows.partition_point(|(r, _)| r < k),
                    Unbounded => rows.len(),
                };
                (start <= end)
                    .then(|| rows.range(start..end))
                    .map(Range::Small)
                    .unwrap_or(Range::Empty)
            }
            Self::Large(tree) => Range::Large(tree.range(range)),
        }
    }
}
