#[no_mangle]
pub fn probe(input: http::Response<String>) -> http::Response<axum_core::body::BoxBody> {
    input.map(axum_core::body::boxed)
}
fn main() { std::hint::black_box(probe as fn(_) -> _); }

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
