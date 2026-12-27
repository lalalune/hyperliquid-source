mod link;
mod table;

use std::hint::black_box;

pub fn keep() {
    black_box(table::send as fn(_, _, _));
    black_box(table::send_unbounded as fn(_, _) -> _);
    black_box(table::send_permit as fn(_, _));
}
