use std::collections::BTreeMap;
use types::{CValidator, Stake};

// Expose the consuming iterator in the same crate as the reader instantiation.
fn rows(m: BTreeMap<CValidator, Stake>) -> Vec<(CValidator, Stake)> {
    m.into_iter().collect()
}
