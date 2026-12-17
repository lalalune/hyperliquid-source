use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn produce(n: u64) -> Result<String, anyhow::Error> {
    if n % 3 == 0 { Err(anyhow::anyhow!("bad {n}")) } else { Ok(format!("ok {n}")) }
}

#[inline(never)]
fn may_panic(n: u64) { if n == 77 { panic!("boom") } }

#[inline(never)]
fn worker(n: u64) -> usize {
    let r = produce(n);
    may_panic(n);
    let l = match &r { Ok(s) => s.len(), Err(_) => 0 };
    black_box(&r);
    l
}

fn main() {
    let n = black_box(std::env::args().count() as u64);
    println!("{}", worker(n));
}
