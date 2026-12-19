#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn add(u: &mut url::Url, k: &str, v: &[String]) -> u32 { let mut q = u.query_pairs_mut(); for x in v { if x.len() == 3 { return 1; } q.append_pair(k, &x.to_string()); if x.len() == 7 { std::hint::black_box(&mut q); return 2; } } if v.len() == 9 { drop(q); return 5; } q.extend_pairs(v.iter().map(|x| (x.as_str(), x.as_str()))); 0 }
fn main() { let mut u = url::Url::parse(&std::env::args().next().unwrap()).unwrap(); let a: Vec<String> = std::env::args().collect(); add(&mut u, &a[0], &a); std::hint::black_box(u); }
