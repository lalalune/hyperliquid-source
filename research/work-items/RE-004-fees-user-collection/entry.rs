fn main() {
    std::hint::black_box((
        model::trial as fn(&[u8]) -> _,
        model::from_json as fn(&str) -> _,
        model::states as fn(&[u8]) -> _,
        model::pair as fn(&[u8]) -> _,
        model::skip as fn(&[u8]) -> _,
    ));
}
