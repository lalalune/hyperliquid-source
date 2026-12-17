use std::hint::black_box;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let b = a[a.len() - 1].as_bytes();
    black_box(exchange_fields::from_rmp(b)).ok();
    black_box(exchange_fields::from_json(b)).ok();
}
