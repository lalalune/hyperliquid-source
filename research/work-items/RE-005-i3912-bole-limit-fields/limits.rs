use serde::Serialize;
use std::{hint::black_box, num::NonZeroU64};
type Limit = Option<NonZeroU64>;
#[derive(Serialize)]
enum SetBole {
    #[serde(rename = "rl")]
    Limits {
        pmdl: Option<u64>,
        pmln: Option<u64>,
        pmbm: Limit,
        ubgln: Option<u64>,
        ubglm: Limit,
        ubuln: Option<u64>,
        ubulm: Limit,
    },
}
fn write(
    x: &SetBole,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    x.serialize(s)
}
fn main() {
    black_box(write as fn(_, _) -> _);
    black_box(rmp_serde::to_vec::<SetBole> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<SetBole> as fn(&_) -> _);
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
