//! Collect `(asset, &Book)` pairs for a list of spot assets.
use crate::books::{Book, Books};

/// Two lists through one closure type, which keeps `Vec::from_iter` out of line.
#[inline(never)]
pub fn with_books<'a>(x: &'a [usize], y: &'a [usize], books: &'a Books) -> [Vec<(usize, &'a Book)>; 2] {
    let f = |&a: &usize| (a, &books[a]);
    [x.iter().map(f).collect(), y.iter().map(f).collect()]
}
