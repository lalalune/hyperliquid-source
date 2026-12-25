//! Users of the routes. They only keep the functions; nothing runs.
use {release::Released, db_routes::db_hub::Tree};
use base_liner::daily_liner::DailyLiner;
use std::{any::Any, collections::BTreeMap, hint::black_box, ptr::drop_in_place};

/// A second user keeps the drop of the tree out of line, as in #115.
#[inline(never)]
pub fn discard<const N: usize>(tree: Tree<N>) {
    drop(tree);
}

pub fn keep<const N: usize>() {
    discard::<N>(black_box(BTreeMap::new()));
    black_box(drop_in_place::<Released<N>> as *const ());
}

#[inline(never)]
pub fn all() {
    keep::<4>();
    keep::<5>();
    keep::<8>();
    keep::<14>();
}

/// A second user of the drop of the writer.
#[inline(never)]
pub fn writer(liner: DailyLiner) {
    let all: Box<dyn Any> = Box::new(liner);
    black_box(all);
}
