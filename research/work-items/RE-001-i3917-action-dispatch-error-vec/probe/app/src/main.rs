fn main() {
    support::touch();
    let n = std::hint::black_box(3u128);
    let v = Vec::from([errs::Error::Wide([n; 6])]);
    let w = errs::one(errs::Error::Text(String::new()));
    std::hint::black_box(&w);
    std::hint::black_box(&v);
}
