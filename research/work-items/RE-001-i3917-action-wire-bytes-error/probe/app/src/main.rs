fn main() {
    support::touch();
    let v: Vec<u8> = std::hint::black_box(vec![1, 2, 3, 4, 5]);
    let r = bytes::decode(&v);
    std::hint::black_box(&r);
}
