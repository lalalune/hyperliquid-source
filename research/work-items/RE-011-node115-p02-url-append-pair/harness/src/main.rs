#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn add(u: &mut url::Url, k: &str, v: &[String]) -> u32 { let mut q = u.query_pairs_mut(); for x in v { if x.len() == 3 { return 1; } let xs = x.to_string(); std::hint::black_box(pin(&q, S::append_pair))(&mut q, k, &xs); if x.len() == 7 { std::hint::black_box(&mut q); return 2; } } if v.len() == 9 { drop(q); return 5; } 0 }
fn main() { let mut u = url::Url::parse(&std::env::args().next().unwrap()).unwrap(); let a: Vec<String> = std::env::args().collect(); add(&mut u, &a[0], &a); std::hint::black_box(u); }
type S<'b, 'c> = url::form_urlencoded::Serializer<'b, url::UrlQuery<'c>>;
fn pin<'a, 'b, 'c>(_: &S<'b, 'c>, f: fn(&'a mut S<'b, 'c>, &'a str, &'a str) -> &'a mut S<'b, 'c>) -> fn(&'a mut S<'b, 'c>, &'a str, &'a str) -> &'a mut S<'b, 'c> { f }
