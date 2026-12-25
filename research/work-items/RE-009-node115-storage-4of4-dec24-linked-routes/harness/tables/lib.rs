//! A crate that uses the generic router of the db crate, as the crates of the six routers in #115.
#![forbid(unsafe_code)]
use db_routes::{db_hub::Tree, routes::route};
use std::{collections::BTreeMap, hint::black_box};

/// A second user keeps the drop of the tree out of line, as in #115.
#[inline(never)]
fn discard<const N: usize>(tree: Tree<N>) {
    drop(tree);
}

fn keep<const N: usize>() {
    discard::<N>(black_box(BTreeMap::new()));
    black_box(route::<String, N> as *const ());
}

pub fn all() {
    keep::<4>();
    keep::<5>();
    keep::<8>();
    keep::<14>();
}

pub mod users;
