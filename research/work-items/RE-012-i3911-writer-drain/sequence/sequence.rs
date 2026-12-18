// Transport #3911, node #115. Keep the iterator local to the report unit.
// Iter and WriterDelay come from the repository sources in build.py.
struct DelayReport(L1Map<String, WriterDelay>);

impl Serialize for DelayReport {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let entries = match &self.0 {
            L1Map::Small(rows) => Iter::Small(rows.iter()),
            L1Map::Large(tree) => Iter::Large(tree.iter()),
        };
        serializer.collect_seq(entries)
    }
}
