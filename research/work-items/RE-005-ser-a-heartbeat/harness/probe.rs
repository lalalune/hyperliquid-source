#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod rows;
use rows::{Row, ValidatorMap};

#[inline(never)]
fn first_wins(rows: &mut Vec<Row>) {
    rows.dedup_by(|later, kept| later.0 == kept.0);
}

fn main() {
    std::hint::black_box(ValidatorMap::from_wire as fn(Vec<Row>) -> _);
    std::hint::black_box(first_wins as fn(&mut Vec<Row>));
}
