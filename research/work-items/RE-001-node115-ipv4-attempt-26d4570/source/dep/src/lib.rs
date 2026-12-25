#[inline(never)]
pub fn pair() -> (String, String) {
    (std::hint::black_box(String::from("a")), std::env::var("X").unwrap_or_default())
}
