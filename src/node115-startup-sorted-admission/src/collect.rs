use node115_startup_admission::View;
use std::collections::BTreeSet;

/// Consume the startup mapper's pair set and build the second, path-only set.
/// A path observed with both flags is eligible in either view. The caller
/// supplies the first set, after mapping and pair deduplication.
pub fn collect_sorted_paths(view: View, pairs: BTreeSet<(String, bool)>) -> BTreeSet<String> {
    match view {
        View::Directories => pairs
            .into_iter()
            .filter(|row| row.1)
            .map(|row| row.0)
            .collect(),
        View::NonDirectories => pairs
            .into_iter()
            .filter(|row| !row.1)
            .map(|row| row.0)
            .collect(),
    }
}
