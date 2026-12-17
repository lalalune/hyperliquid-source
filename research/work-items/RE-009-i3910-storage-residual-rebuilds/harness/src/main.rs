#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn adhoc(s: String) -> anyhow::Error {
    anyhow::anyhow!(s)
}

fn main() {
    let _ = &ALLOC;
    for a in std::env::args() {
        println!("{:?}", adhoc(a));
    }
}
