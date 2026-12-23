#[cfg(not(test))]
mod allocator;
use lookup::*;
use std::collections::BTreeSet;
#[unsafe(no_mangle)]
pub fn project(
    rows: Vec<Row>,
    s: &State,
    protected: &BTreeSet<Key>,
    seen: &mut bool,
    limit: usize,
) -> Vec<Row> {
    rows.into_iter()
        .filter_map(|(key, weight)| {
            if !s.profiles.contains_key(&key) {
                return None;
            }
            if !protected.contains(&key) && s.threshold != 0 {
                let owner = key;
                let x = lookup::lookup(&s.outer, &owner)?.get(&key)?;
                if x[0] < s.threshold {
                    return None;
                }
            }
            if weight > 0 {
                *seen = true;
            }
            Some((key, weight))
        })
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::project;
    use std::collections::BTreeSet;
    include!("tests.rs");
}
