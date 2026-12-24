use aw_jsonrej::rejection_response;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let f: fn(axum::extract::rejection::JsonRejection) -> axum::response::Response = rejection_response;
    std::hint::black_box(f);
    #[cfg(not(feature = "bare"))]
    std::hint::black_box(aw_jsonrej::route as fn() -> _);
}
