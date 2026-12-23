//! `l1/src/book/book/mod.rs` 1148-1149: copy of the first order resting on the opposite side.
#![forbid(unsafe_code)]
use hl_re006_ob_book::order::{flip, Book, BookOrder, Terms};
use hl_re006_ob_book::pair::Pair;
use hl_re006_ob_ext::Side;

/// A second owner of `Terms` keeps its drop glue out of line.
#[inline(never)]
pub fn consume_terms(t: Terms) -> i64 { t.limit_px }

/// The first order of both sides.
#[inline(never)]
pub fn top_orders(book: &Book) -> Pair<BookOrder> {
    let a = first_opposite(book, Side::A);
    let b = first_opposite(book, Side::B);
    Pair([a, b])
}
#[inline(never)]
fn first_opposite(book: &Book, side: Side) -> BookOrder {
    let (_, level) = book.sides.get(flip(side)).iter().next().unwrap();
    book.slab.get(level.head.unwrap()).unwrap().clone()
}
