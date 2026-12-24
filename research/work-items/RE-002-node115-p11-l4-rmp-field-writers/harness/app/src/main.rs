// MIT. Calls both encoders so that every instance is kept.
#![forbid(unsafe_code)]
use l4_types::{order, others, Books, Row, SideMap, Snapshot};
use primitive_types::H160;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn books<O: Clone>(o: O) -> Books<O> {
    let rows = vec![Row::WithUser((H160([1; 20]), o.clone())), Row::Plain(o)];
    let sides = SideMap([rows.clone(), rows.clone()]);
    let mut books = Books::new();
    books.insert("A".into(), Snapshot::Book(sides.clone()));
    books.insert("B".into(), Snapshot::WithUntriggered { book_orders: sides, untriggered_orders: rows });
    std::hint::black_box(books)
}

fn main() {
    let a = books(order::Order::default());
    let b = books(order::OrderWithPriority::default());
    let n = std::hint::black_box(others::Nested::default());
    let o = std::hint::black_box(others::Outer::default());
    println!("{} {}", l4_rmp_user::run(&a, &b, &n, &o), l4_json_user::run(&a, &b, &n, &o));
}
