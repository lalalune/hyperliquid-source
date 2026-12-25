// MIT.
use crate::{work, Row, State};
use std::hint::black_box;

pub type Hash = [u8; 32];
pub enum Tree { Leaf([u8; 31]), Rows(Vec<Row>) }
pub fn tree(state: &State, blocking: bool) -> Tree {
    build(state, blocking)
}
#[inline(never)]
fn build(state: &State, blocking: bool) -> Tree {
    work(state);
    black_box((state, blocking));
    black_box(None).unwrap()
}
#[inline(never)]
pub fn root(tree: &Tree) -> Hash {
    work(tree);
    black_box(tree);
    black_box([0; 32])
}

