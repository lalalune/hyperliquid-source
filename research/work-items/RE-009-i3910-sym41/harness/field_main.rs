use std::hint::black_box;
fn main() {
 storage_visitors::keep_fields();
 black_box(storage_visitors::account64 as *const ());
 black_box(storage_visitors::account128 as *const ());
 black_box(storage_visitors::account256 as *const ());
}
