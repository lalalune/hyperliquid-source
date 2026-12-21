impl<'a> serde_json::ser::AccountRecord for Change<'a> {
    type Book = L1Map<Indexed, State>;
    type Key = Address;
    type State = State;
    #[inline(always)]
    fn view(&self) -> serde_json::ser::ReportEntry<'_, Self::Book, Self::Key, Self::State> {
        use serde_json::ser::ReportEntry;
        match self {
            Self::Snapshot(book) => ReportEntry::Snapshot(*book),
            Self::Diff(key, state) => ReportEntry::Diff(key, state),
        }
    }
}
impl<'a> serde_json::ser::AccountBatch for Batch<'a> {
    type Item = Change<'a>;
    #[inline(always)]
    fn items(&self) -> &[Self::Item] {
        self.0
    }
}
impl<K, V> L1Map<K, V> {
    fn with_iter<'a>(&'a self, out: &mut Option<Iter<'a, K, V>>) {
        *out = Some(match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(t.iter()),
        })
    }
}
