#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[tokio::main]
async fn main() {
    let s = std::sync::Arc::new(web::State { n: Default::default() });
    let _ = axum::Server::bind(&([127, 0, 0, 1], 0).into()).serve(web::router(s).into_make_service()).await;
}
