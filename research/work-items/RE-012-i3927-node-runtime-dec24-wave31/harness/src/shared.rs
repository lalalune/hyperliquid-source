//! The record and its input.
use crate::content::Content;
use std::{hint::black_box, sync::Arc};

pub struct Sink {
    pub name: String,
    pub x: u64,
}
pub struct Start {
    pub name: String,
    pub sink: Sink,
    pub height: u64,
    /// Not read by `record`.
    pub skip: [u64; 4],
    pub hash: [u64; 4],
}
pub struct Shared {
    pub content: Content,
    pub height: u64,
}
pub struct Record {
    pub sink: Sink,
    pub shared: Arc<Shared>,
}
/// Second user of the content in this unit.
pub fn more(c: Content) {
    black_box(&c);
}
