pub fn parse(input:&str) -> bool {
    std::hint::black_box(serde_json::from_slice::<serde_json::Value>(input.as_bytes())).is_ok()
}
pub fn keep() { std::hint::black_box(parse as *const ()); }
