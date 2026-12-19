#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn trimmed(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_owned()) }
}
#[inline(never)]
pub fn parse<'a>(name: &'a str, key: &str) -> Option<(&'a str, u64)> {
    let (p, d) = name.split_once(key)?;
    Some((p.trim(), d.trim().parse().ok()?))
}
#[inline(never)]
pub fn other(name: &str) -> usize { name.trim().len() + name.trim_end().len() }
fn main() {
    let v: Vec<String> = std::env::args().collect();
    std::hint::black_box(trimmed(std::hint::black_box(&v[0])));
    std::hint::black_box(parse(std::hint::black_box(&v[0]), &v[1]));
    std::hint::black_box(other(std::hint::black_box(&v[0])));
}
