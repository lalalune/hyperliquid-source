use std::collections::BTreeMap;
use types::{User, Vote};

// Expose the consuming iterator in the same crate as the reader instantiation.
fn rows(m: BTreeMap<User, Vote>) -> Vec<(User, Vote)> {
    m.into_iter().collect()
}
