//! Compared writers: the scope closure created for each function.
use crate::{lock::*, model::*};
use std::{
    hint::black_box,
    sync::{Arc, atomic::AtomicU64},
};

pub fn w_4fccd50(l: &Lock<[u64; 7]>, user: &[u8; 20], site: &Site) {
    outside(move || {
        l.compute_write(
            move |g| {
                let mut keep = user;
                retain(g, &mut keep)
            },
            site,
        )
    })
}
pub fn w_2a5cc50(l: &Lock<Arc<AtomicU64>>, new: Arc<AtomicU64>, site: &Site) {
    outside(move || l.compute_write(move |g| *g = new, site))
}
pub fn w_2a5c2e0(l: &Lock<Vec<Row>>, new: Vec<Row>, site: &Site) {
    outside(move || l.compute_write(move |g| *g = new, site))
}
#[inline(never)]
pub fn drop_rows(rows: Vec<Row>) {
    drop(rows);
}
#[inline(never)]
pub fn reset_rows(rows: &mut Vec<Row>) {
    rows.clear();
    *rows = Vec::new();
}

pub fn keep() {
    black_box((w_4fccd50 as *const (), w_2a5cc50 as *const (), w_2a5c2e0 as *const ()));
    black_box((drop_rows as *const (), reset_rows as *const ()));
}
