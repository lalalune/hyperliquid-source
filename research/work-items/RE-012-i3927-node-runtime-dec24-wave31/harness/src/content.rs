//! What a record holds.
use base::{lists::Lists, Tables};
use std::hint::black_box;

pub enum Payload {
    Lists(Lists),
    Tables(Tables, [u64; 4]),
    Boxed(Box<[u64; 0x306]>),
}
pub enum Content {
    Named(String, Payload),
    Empty,
    Other,
}
/// Second user of the lists in this unit.
pub fn show(l: Lists) {
    black_box(&l);
}
