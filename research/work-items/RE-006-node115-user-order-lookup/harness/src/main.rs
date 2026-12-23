use std::hint::black_box;

use order_lookup::*;

#[inline(never)]
fn rows(book: &Book, items: &[Item], user: &User) -> Vec<Row> {
    let mut rows = Vec::new();
    for item in items {
        if let Some(it) = book.user_orders(user) {
            let mut m = it.map(|o| Row { x: item.x, d2: o.d2, e0: o.e0, b0: o.b0, f0: o.f0 });
            rows.extend(m.by_ref());
        }
    }
    rows
}

#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    if let Some((b, i, u)) = black_box(None::<(&Book, &[Item], &User)>) {
        black_box(rows(b, i, u).len());
    }
    black_box(std::mem::size_of::<Order>());
    if let Some((b, x, y, a, s, u, r)) = black_box(None::<(&Book, &[u64], &[u64], &u64, &State, &User, &mut Vec<u64>)>) {
        black_box(split(&b.ids, &b.slab, x, y, a, s, u, r));
    }
}
