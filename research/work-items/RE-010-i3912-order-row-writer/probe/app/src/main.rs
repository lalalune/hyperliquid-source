#![forbid(unsafe_code)]
fn main() {
    support::touch();
    std::hint::black_box(encode::encode as fn(_) -> _);
}
