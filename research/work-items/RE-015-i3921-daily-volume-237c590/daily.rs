include!("../../../src/info-api/src/daily_volume.rs");
#[path = "../RE-001-node115-staking-link-confirm/harness/jemalloc.rs"]
mod jemalloc;
#[global_allocator]
static GLOBAL: jemalloc::Jemalloc = jemalloc::Jemalloc;

// Keep the collector callable through its full Rust ABI during ThinLTO.
fn retain<I: Iterator<Item = Row>>(iter: I) -> Vec<Row> {
    std::hint::black_box(gather::<I> as fn(I) -> Vec<Row>)(iter)
}
#[no_mangle]
pub fn project(query: Query<'_>) -> Vec<Row> {
    retain(rows(query))
}
fn main() {
    std::hint::black_box(project as fn(Query<'_>) -> Vec<Row>);
}
