//! Saturating sum used all over the node.
use crate::time::add;
pub fn total<I: Iterator<Item = usize>>(rows: I, init: usize) -> usize {
    let mut sum = init;
    for n in rows {
        sum = add(sum, n);
    }
    sum
}
