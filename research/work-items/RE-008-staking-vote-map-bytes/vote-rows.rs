use std::collections::BTreeMap;
use types::{CValidator, Wei};

// Expose the consuming iterator in the same crate as the reader instantiation.
fn rows(m: BTreeMap<CValidator, Wei>) -> Vec<(CValidator, Wei)> {
    m.into_iter().collect()
}
