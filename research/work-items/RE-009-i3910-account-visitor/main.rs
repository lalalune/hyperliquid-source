use std::hint::black_box;
fn main() {
    black_box(account::read_account as fn(_) -> _);
    black_box(account::skip_sequence as fn(_) -> _);
}
