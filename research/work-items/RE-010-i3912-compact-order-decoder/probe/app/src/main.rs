#![forbid(unsafe_code)]
fn main() {
    support::touch();
    let v: Vec<u8> = std::hint::black_box(vec![1, 2, 3, 4, 5]);
    std::hint::black_box(&order::decode_body(&v));
}
