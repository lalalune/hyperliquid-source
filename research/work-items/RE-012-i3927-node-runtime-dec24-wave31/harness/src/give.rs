//! Users of the types outside the unit of `record`.
use crate::{content::*, shared::Record};
use std::hint::black_box;

pub fn give(c: Content, t: base::Tables, p: Payload, r: Record) {
    black_box((&c, &t, &p, &r));
}
pub fn give2(c: Content, e: base::NodeError) {
    black_box((&c, &e));
}
