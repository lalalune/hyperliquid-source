use std::collections::BTreeSet;

/// Sort the decimal names under `base_dir` by value and render them again.
/// Different spellings of a number produce repeated canonical paths.
///
/// # Panics
/// Panics if `base_dir` already ends with a slash.
#[must_use]
pub fn numeric_paths(paths: BTreeSet<String>, base_dir: &str, suffix: Option<&str>) -> Vec<String> {
    assert!(!base_dir.ends_with('/'));
    let suffix = suffix.unwrap_or("");
    let prefix = format!("{base_dir}/");
    let mut numbers: Vec<u64> = paths
        .into_iter()
        .filter_map(|path| {
            path.strip_prefix(&prefix)?
                .strip_suffix(suffix)?
                .parse()
                .ok()
        })
        .collect();
    numbers.sort_unstable();
    numbers
        .into_iter()
        .map(|number| format!("{prefix}{number}{suffix}"))
        .collect()
}
