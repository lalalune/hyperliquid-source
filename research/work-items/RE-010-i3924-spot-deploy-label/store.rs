// Bound the insertion separately from the dispatch-side lookup.
#[inline(never)]
fn store<'a>(entry: indexmap::map::VacantEntry<'a, H160, String>, label: String) -> &'a mut String {
    entry.insert(label)
}
