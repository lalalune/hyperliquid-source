#[no_mangle]
pub fn erase(value: &url::ParseError) -> &dyn std::error::Error {
    value
}
fn main() {
    std::hint::black_box(erase as *const ());
}
