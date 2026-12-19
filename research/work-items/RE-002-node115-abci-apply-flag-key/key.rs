use std::cell::Cell;
thread_local! { pub static FLAG: Cell<bool> = const { Cell::new(false) }; }
fn main() { std::hint::black_box(&FLAG); }
