#![allow(dead_code)]
mod queue;
mod tag95_native;
mod tag95_order;
mod tag95_payload;
use queue::*;
use std::collections::VecDeque;
#[unsafe(no_mangle)]
pub fn lookup(rows: &VecDeque<QueueRow>, query: &QueueKey) -> Result<usize, usize> {
    search_queue(rows, query)
}
fn main() {}
