#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Raw<'a> = serde_json::Result<Vec<&'a serde_json::value::RawValue>>;
fn ignored<'a>() -> fn(&'a str) -> serde_json::Result<serde::de::IgnoredAny> { serde_json::from_str::<serde::de::IgnoredAny> }
fn batch<'a>() -> fn(&'a str) -> Raw<'a> { serde_json::from_str::<Vec<&serde_json::value::RawValue>> }
fn main() {
    let s: String = std::env::args().next().unwrap_or_default();
    let a = std::hint::black_box(ignored())(&s).is_ok();
    let b = std::hint::black_box(batch())(&s).map(|v| v.len()).unwrap_or(0);
    std::hint::black_box((a, b));
}
