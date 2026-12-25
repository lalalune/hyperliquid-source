//! Keeps the functions reachable. Nothing is linked or run.
mod jem;
use base::{order_counts, others, user::User};
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    let book: &mut order_counts::Book = black_box(None).unwrap();
    let (users, oid) = (black_box([User([1; 20]), User([2; 20])]), black_box(10u64));
    order_counts::perp(book, &users, oid, oid);
    order_counts::spot(book, &users, oid, oid);
    others::all(book, users[0], oid);
}
