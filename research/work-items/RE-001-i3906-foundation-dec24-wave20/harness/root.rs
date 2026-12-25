mod jem;
#[global_allocator]
static A: jem::Jemalloc = jem::Jemalloc;
fn main() { std::hint::black_box((base::wide as fn(_), base::narrow as fn(_))); }
