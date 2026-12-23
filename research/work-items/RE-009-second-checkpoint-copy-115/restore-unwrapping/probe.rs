fn main() {
    std::env::args().nth(1).ok_or("missing").unwrap();
}
