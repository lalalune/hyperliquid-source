use node115_latency_ema_projection::{line::Rows, Key, Row, Trackers};
use std::collections::btree_set;

type Input<'a> = (btree_set::Iter<'a, Key>, &'a Trackers);

#[inline(never)]
fn project((keys, trackers): Input<'_>) -> Vec<Row> {
    keys.filter_map(|k| trackers.project(k).unwrap()).collect()
}

#[no_mangle]
pub fn batch(input: &Input<'_>) -> Rows {
    Rows::from_projected(project(input.clone()))
}
