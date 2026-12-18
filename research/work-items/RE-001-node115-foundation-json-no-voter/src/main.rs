use niche_rows::{BySignature, Votes};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let text = black_box("");
    let _ = black_box(serde_json::from_str::<Votes>(text));
    let _ = black_box(serde_json::from_str::<BySignature>(text));
}
